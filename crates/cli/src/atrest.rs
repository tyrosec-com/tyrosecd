//! Scan of existing files ("malware at rest"), at most once a day.
//!
//! The write watcher only sees files that are written. Malware that was dropped before the agent was installed (or
//! while it was not running) is found here: web roots and the temp folders are walked at low priority and the files
//! that can be executed are checked with the YARA rules and the hash list of the rule package.
//!
//! Design (plan H2):
//! - The walk runs in a **child process** (`tyrosecd atrest-child`, same binary). The child loads the extended rule set
//!   (or the permanent one if the package has none), scans, and exits – so the memory of the larger rule set is returned
//!   to the system completely and a crash or hang inside the YARA engine cannot touch the agent. Address space,
//!   core dumps and CPU time of the child are limited.
//! - Read only: nothing is changed, moved or deleted. Files are read with `safe_read` (regular local files only: no
//!   FIFO, device, network or FUSE mount). Symbolic links and other file systems are not followed.
//! - Bounded: files and entries per run, run time, file size. A run that hits a bound saves its position and continues
//!   there the next day (`atrest.json`); when the walk is complete the next cycle starts from the beginning.
//! - Paced like the remaining-roots scan (25 % of a core), nice 19, I/O class idle.
//! - Only file types that can run: PHP family, js, sh, py, pl, and ELF files (executable bit, or in a temp folder).
//!   Data folders are skipped; in upload folders only PHP family files are looked at.
//! - Findings are reported as detections `malware_at_rest` (YARA) and `malware_hash` (hash list); the central server
//!   runs both in trial mode first. Reports contain path, hash, rule names – never file content.

use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tyrosd_core::fsutil;
use tyrosd_proto as pb;
use tyrosd_transport::{rules, Spool};
use tyrosd_yara::hashlist::HashList;
use tyrosd_yara::Engine;

use crate::monitor::{log, STOP};
use crate::yara_rules::{MAX_OTHER, MAX_WEB};

/// Share of a core the walk may use (same value as the paced scan of the remaining roots)
pub const DUTY_PCT: u8 = 25;
/// Limits of one run
pub const MAX_FILES: u64 = 50_000;
pub const MAX_ENTRIES: u64 = 2_000_000;
pub const MAX_SECS: u64 = 45 * 60;
const MAX_DEPTH: usize = 16;
const MAX_DIR_ENTRIES: usize = 200_000;
/// at most this many detections per run (the rest is summarised)
const MAX_REPORTS: usize = 25;
/// a path that was reported is reported again after this time at the earliest
const REPORT_AGAIN_S: u64 = 7 * 86400;
/// at most this often (seconds since the start of the last run)
const EVERY_S: u64 = 86_400;
/// after a failed run (no result: child did not start, was killed by the OOM killer, timed out) the wait doubles per failure
/// in a row, at most 2^3 times (8 days)
const MAX_FAIL_SHIFT: u32 = 3;
/// per-host spread of the first run after each start of the agent (0 .. this, derived from the machine id)
const SPREAD_S: u64 = 4 * 3600;
/// byte limit of one run (bytes read from files; a 4-byte look at a file counts 4)
pub const MAX_BYTES: u64 = 512 << 20;
/// no run in the first minutes after the agent started (initial scan, rule loading)
const WARMUP: Duration = Duration::from_secs(15 * 60);
/// the child must show a sign of life this often, otherwise it is killed
const SILENCE: Duration = Duration::from_secs(180);
/// Folders that never hold code of interest
const SKIP_DIRS: &[&str] = &["node_modules", ".git", ".svn", ".hg", "data", "lost+found"];
/// Upload folders: only PHP family files count (an uploaded .php is the classic web shell)
const UPLOAD_DIRS: &[&str] = &["uploads", "upload", "media", "files", "attachments", "storage"];
const PHP_EXT: &[&str] = &["php", "phtml", "phar", "php3", "php4", "php5", "php7", "php8", "pht", "phps", "inc"];
const SCRIPT_EXT: &[&str] = &["js", "sh", "py", "pl"];
pub const TMP_ROOTS: &[&str] = &["/tmp", "/var/tmp", "/dev/shm"];

// ---------------------------------------------------------------- messages child → parent

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(tag = "t")]
pub enum Msg {
    /// YARA matches in a file
    #[serde(rename = "hit")]
    Hit { path: String, sev: String, rule: String, detail: String },
    /// match in the list of known malware hashes
    #[serde(rename = "hash")]
    Hash { path: String, family: String, detail: String },
    /// progress and resume position
    #[serde(rename = "cur")]
    Cur { path: String },
    #[serde(rename = "done")]
    Done(Summary),
    #[serde(rename = "error")]
    Error { msg: String },
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
pub struct Summary {
    pub files: u64,
    pub entries: u64,
    pub bytes: u64,
    pub hits: u64,
    pub hash_hits: u64,
    /// the walk reached its end (otherwise it stopped at a limit and continues next time)
    pub complete: bool,
    pub stopped: String,
    pub skipped_dirs: u64,
    pub ms: u64,
    pub rules: u64,
    pub extended: bool,
    pub hashes: u64,
    pub rss_before_kb: u64,
    pub rss_loaded_kb: u64,
    pub rss_peak_kb: u64,
}

// ---------------------------------------------------------------- walk (runs in the child)

#[derive(Clone)]
pub struct Opts {
    pub roots: Vec<String>,
    /// position of the last run (path of the last file handled); empty = start
    pub cursor: String,
    pub max_files: u64,
    pub max_entries: u64,
    pub max_secs: u64,
    pub duty_pct: u8,
    /// bytes read from files in one run
    pub max_bytes: u64,
}

impl Opts {
    #[cfg(test)]
    pub fn new(roots: Vec<String>, cursor: String) -> Opts {
        Opts { roots, cursor, max_files: MAX_FILES, max_entries: MAX_ENTRIES, max_secs: MAX_SECS, duty_pct: DUTY_PCT, max_bytes: MAX_BYTES }
    }
}

#[derive(Clone, Copy, PartialEq)]
struct Kind {
    tmp: bool,
    upload: bool,
}

struct Pacer {
    duty: u8,
    busy: Duration,
    t0: Instant,
}

impl Pacer {
    fn new(duty: u8) -> Pacer {
        Pacer { duty, busy: Duration::ZERO, t0: Instant::now() }
    }
    /// called after each unit of work: sleeps so that the share of work time stays at `duty` percent
    fn unit(&mut self) {
        self.busy += self.t0.elapsed();
        if self.duty < 100 && self.busy >= Duration::from_millis(20) {
            let d = self.duty.clamp(1, 100) as u32;
            let sleep = (self.busy * (100 - d) / d).min(Duration::from_secs(2));
            std::thread::sleep(sleep);
            self.busy = Duration::ZERO;
        }
        self.t0 = Instant::now();
    }
}

struct Walk<'a> {
    o: &'a Opts,
    engine: Option<&'a Engine>,
    hashes: Option<&'a HashList>,
    stop: &'a dyn Fn() -> bool,
    emit: &'a mut dyn FnMut(Msg),
    s: Summary,
    pace: Pacer,
    deadline: Instant,
    last_path: String,
    last_cur: Instant,
    halted: bool,
}

impl Walk<'_> {
    fn halt(&mut self, why: &str) {
        if !self.halted {
            self.halted = true;
            self.s.stopped = why.to_string();
        }
    }

    fn check_limits(&mut self) -> bool {
        if self.halted {
            return true;
        }
        if (self.stop)() {
            self.halt("stop");
        } else if Instant::now() >= self.deadline {
            self.halt("time");
        } else if self.s.files >= self.o.max_files {
            self.halt("files");
        } else if self.s.entries >= self.o.max_entries {
            self.halt("entries");
        } else if self.s.bytes >= self.o.max_bytes {
            self.halt("bytes");
        }
        self.halted
    }

    fn progress(&mut self) {
        if self.last_cur.elapsed() >= Duration::from_secs(5) && !self.last_path.is_empty() {
            self.last_cur = Instant::now();
            let p = self.last_path.clone();
            (self.emit)(Msg::Cur { path: p });
        }
    }

    fn dir(&mut self, dir: &Path, depth: usize, kind: Kind, dev: u64) {
        let Some(ds) = dir.to_str() else { return };
        let Some(rd) = fsutil::read_dir_local(dir) else { return };
        let mut ents: Vec<(String, bool, std::fs::Metadata)> = Vec::new();
        for e in rd.flatten().take(MAX_DIR_ENTRIES) {
            let Ok(ft) = e.file_type() else { continue };
            // symbolic links, sockets, FIFOs, devices: never
            if !(ft.is_file() || ft.is_dir()) {
                continue;
            }
            let Some(name) = e.file_name().to_str().map(|n| n.to_string()) else { continue };
            // a network/FUSE mount point below a root: not even a stat (a dead mount blocks it)
            if ft.is_dir() && fsutil::is_network_path(&e.path()) {
                self.s.skipped_dirs += 1;
                continue;
            }
            let Ok(m) = e.metadata() else { continue };
            ents.push((name, ft.is_dir(), m));
        }
        ents.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let o = self.o;
        let comp = cursor_comp(&o.cursor, ds);
        for (name, is_dir, m) in ents {
            if self.check_limits() {
                return;
            }
            let path = if ds.ends_with('/') { format!("{ds}{name}") } else { format!("{ds}/{name}") };
            // resume: entries up to the cursor were handled in an earlier run; a directory that contains the cursor is
            // entered again, the cursor stays valid inside it
            if let Some(c) = comp {
                match name.as_bytes().cmp(c.as_bytes()) {
                    std::cmp::Ordering::Less => continue,
                    std::cmp::Ordering::Equal if !is_dir || o.cursor == path => continue,
                    _ => {}
                }
            }
            self.s.entries += 1;
            if is_dir {
                let lower = name.to_ascii_lowercase();
                if depth + 1 > MAX_DEPTH || m.dev() != dev || SKIP_DIRS.contains(&lower.as_str()) || (kind.tmp && lower.starts_with("systemd-private-")) {
                    self.s.skipped_dirs += 1;
                } else {
                    let k = Kind { upload: kind.upload || UPLOAD_DIRS.contains(&lower.as_str()), ..kind };
                    self.dir(Path::new(&path), depth + 1, k, dev);
                    if self.halted {
                        return;
                    }
                }
            } else {
                self.file(&path, &name, &m, kind);
            }
            self.pace.unit();
            // position after a completely handled entry
            self.last_path.clear();
            self.last_path.push_str(&path);
            self.progress();
        }
    }

    fn file(&mut self, path: &str, name: &str, m: &std::fs::Metadata, kind: Kind) {
        let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
        let php = PHP_EXT.contains(&ext.as_str());
        let script = php || SCRIPT_EXT.contains(&ext.as_str());
        let len = m.len();
        if len == 0 {
            return;
        }
        let elf_candidate = !script && (m.mode() & 0o111 != 0 || kind.tmp) && len >= 64;
        if kind.upload && !php {
            return;
        }
        if !script && !elf_candidate {
            return;
        }
        let limit = if kind.tmp || elf_candidate { MAX_OTHER } else { MAX_WEB };
        if len > limit {
            return;
        }
        // every opened file counts against the file and byte limits, also when it turns out not to be interesting
        let Ok((mut f, size)) = fsutil::open_regular(Path::new(path)) else { return };
        self.s.files += 1;
        if size > limit {
            return;
        }
        let mut data = Vec::new();
        if elf_candidate {
            // look at the 4 magic bytes first; the rest is read only for a real ELF file
            let mut magic = [0u8; 4];
            let ok = f.read_exact(&mut magic).is_ok();
            self.s.bytes += 4;
            if !ok || &magic != b"\x7fELF" {
                drop_cache(&f);
                return;
            }
            data.extend_from_slice(&magic);
        }
        let before = data.len() as u64;
        let got = (&mut f).take(limit + 1 - before).read_to_end(&mut data).is_ok();
        self.s.bytes += data.len() as u64 - before;
        drop_cache(&f);
        if !got || data.len() as u64 > limit {
            return;
        }
        if let Some(h) = self.hashes.and_then(|l| tyrosd_yara::check_hash(l, &data)) {
            self.s.hash_hits += 1;
            (self.emit)(Msg::Hash { path: path.to_string(), family: h.family.clone(), detail: tyrosd_yara::hash_detail(path, &h) });
        }
        if let Some(e) = self.engine {
            let hits = tyrosd_core::guard::isolated("YARA scan of an existing file", || e.scan(&data)).unwrap_or_default();
            if !hits.is_empty() {
                self.s.hits += 1;
                (self.emit)(Msg::Hit {
                    path: path.to_string(),
                    sev: tyrosd_yara::severity(&hits).to_string(),
                    rule: hits[0].rule.clone(),
                    detail: tyrosd_yara::detail(path, &hits),
                });
            }
        }
    }
}

/// The scan must not push the pages of the web site out of the page cache (and not count them in the cgroup): clean pages
/// of a file that was read are dropped again (advice only, errors are ignored)
fn drop_cache(f: &std::fs::File) {
    use std::os::fd::AsRawFd;
    // SAFETY: plain syscall on a valid descriptor
    unsafe {
        libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED);
    }
}

/// First path component of `cursor` below `dir` (None if the cursor is not inside `dir`)
fn cursor_comp<'a>(cursor: &'a str, dir: &str) -> Option<&'a str> {
    if cursor.is_empty() {
        return None;
    }
    let rest = cursor.strip_prefix(dir.trim_end_matches('/'))?.strip_prefix('/')?;
    rest.split('/').next().filter(|c| !c.is_empty())
}

/// Walk the roots (sorted) from the cursor on. `stop` is polled between entries.
pub fn walk(o: &Opts, engine: Option<&Engine>, hashes: Option<&HashList>, stop: &dyn Fn() -> bool, emit: &mut dyn FnMut(Msg)) -> Summary {
    let t = Instant::now();
    let mut w = Walk {
        o,
        engine,
        hashes,
        stop,
        emit,
        s: Summary::default(),
        pace: Pacer::new(o.duty_pct),
        deadline: t + Duration::from_secs(o.max_secs),
        last_path: String::new(),
        last_cur: Instant::now(),
        halted: false,
    };
    let mut roots: Vec<String> = o.roots.iter().map(|r| r.trim_end_matches('/').to_string()).filter(|r| !r.is_empty()).collect();
    roots.sort();
    roots.dedup();
    for r in &roots {
        if w.check_limits() {
            break;
        }
        // a root that sorts before the cursor (and does not contain it) was finished in an earlier run
        if !o.cursor.is_empty() && r.as_str() < o.cursor.as_str() && !o.cursor.starts_with(&format!("{r}/")) {
            continue;
        }
        let p = Path::new(r);
        if fsutil::is_network_path(p) {
            continue;
        }
        let Ok(m) = std::fs::metadata(p) else { continue };
        if !m.is_dir() {
            continue;
        }
        let kind = Kind { tmp: TMP_ROOTS.contains(&r.as_str()), upload: false };
        w.dir(p, 0, kind, m.dev());
    }
    w.s.complete = !w.halted;
    w.s.ms = t.elapsed().as_millis() as u64;
    if w.s.complete {
        w.last_path.clear();
    }
    let s = w.s.clone();
    let last = w.last_path.clone();
    // final position (a complete walk has none)
    (w.emit)(Msg::Cur { path: last });
    s
}

// ---------------------------------------------------------------- child process

/// Raise the OOM score of this process (raising is allowed without privilege); errors are ignored.
/// No `RLIMIT_DATA`: the address-space limit below already bounds the memory, and DATA is counted differently by kernels.
pub fn set_oom_score_adj(path: &str, v: i32) -> bool {
    std::fs::write(path, v.to_string()).is_ok()
}

fn rss_kb(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find(|l| l.starts_with(field))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

/// Entry point of `tyrosecd atrest-child`: lowers priority, limits itself, loads the rules, walks, prints JSON lines.
pub fn child_main(data_dir: &str, o: Opts, limits: bool) -> i32 {
    // the child lives in the cgroup of the service: if memory runs out, the kernel must pick the child first
    set_oom_score_adj("/proc/self/oom_score_adj", 1000);
    // SAFETY: simple syscalls without pointers (ioprio_set: idle class; nice 19)
    unsafe {
        libc::syscall(libc::SYS_ioprio_set, 1 as libc::c_long, 0 as libc::c_long, (3 as libc::c_long) << 13);
        libc::setpriority(libc::PRIO_PROCESS, 0, 19);
    }
    if limits {
        let set = |c: libc::rlimit| c;
        let core = set(libc::rlimit { rlim_cur: 0, rlim_max: 0 });
        // address space of the child (the rules of the extended package need roughly 100–250 MB)
        let addr = set(libc::rlimit { rlim_cur: 1 << 30, rlim_max: 1 << 30 });
        let cpu = set(libc::rlimit { rlim_cur: (MAX_SECS + 600) as libc::rlim_t, rlim_max: (MAX_SECS + 600) as libc::rlim_t });
        // SAFETY: plain syscalls with valid structs
        unsafe {
            libc::setrlimit(libc::RLIMIT_CORE, &core);
            libc::setrlimit(libc::RLIMIT_AS, &addr);
            libc::setrlimit(libc::RLIMIT_CPU, &cpu);
        }
    }
    let out = std::io::stdout();
    let mut emit = |m: Msg| {
        use std::io::Write;
        let mut l = out.lock();
        let _ = writeln!(l, "{}", serde_json::to_string(&m).unwrap_or_default());
        let _ = l.flush();
    };
    let Some(v) = rules::current(data_dir) else {
        emit(Msg::Error { msg: "no rule package".into() });
        return 2;
    };
    let dir = rules::dir(data_dir, &v);
    let before = rss_kb("VmRSS:");
    let (engine, extended) = if dir.join(tyrosd_yara::EXT_RULES).is_file() && dir.join(tyrosd_yara::EXT_META).is_file() {
        (Engine::load_extended(&dir, &v), true)
    } else {
        (Engine::load(&dir, &v), false)
    };
    let engine = match engine {
        Ok(e) => e,
        Err(e) => {
            emit(Msg::Error { msg: format!("rules {v} do not load: {e:#}") });
            return 2;
        }
    };
    let loaded = rss_kb("VmRSS:");
    let hash_file = dir.join("hashes.bin");
    let hashes = match HashList::open(&hash_file) {
        Ok(h) => Some(h),
        Err(e) => {
            // 0.9.18: a damaged list used to switch the hash check off without a trace (a package without the file is normal)
            if hash_file.is_file() {
                log(format!("Scan of existing files: malware hash list {} ignored (no hash check in this run): {e}", hash_file.display()));
            }
            None
        }
    };
    let mut s = walk(&o, Some(&engine), hashes.as_ref(), &|| false, &mut emit);
    s.rules = engine.count as u64;
    s.extended = extended;
    s.hashes = hashes.as_ref().map(|h| h.count as u64).unwrap_or(0);
    s.rss_before_kb = before;
    s.rss_loaded_kb = loaded;
    s.rss_peak_kb = rss_kb("VmHWM:");
    emit(Msg::Done(s));
    0
}

// ---------------------------------------------------------------- parent: schedule, supervise, report

#[derive(Serialize, Deserialize, Default, Clone, Debug)]
pub struct State {
    #[serde(default)]
    pub last_start: u64,
    #[serde(default)]
    pub last_done: u64,
    #[serde(default)]
    pub cursor: String,
    #[serde(default)]
    pub cycles: u64,
    #[serde(default)]
    pub reported: std::collections::BTreeMap<String, u64>,
    #[serde(default)]
    pub last: Option<Summary>,
    /// failed runs in a row (no result)
    #[serde(default)]
    pub fails: u32,
}

fn now_s() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn state_path(dd: &str) -> String {
    format!("{dd}/atrest.json")
}

pub fn load_state(dd: &str) -> State {
    fsutil::safe_read(state_path(dd), 1 << 20).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Writes the state file; `false` if it could not be written (disk full, read-only data directory, ...)
pub fn save_state(dd: &str, s: &State) -> bool {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let p = state_path(dd);
    let tmp = format!("{p}.tmp");
    let Ok(js) = serde_json::to_vec(s) else { return false };
    let ok = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp).and_then(|mut f| f.write_all(&js)).is_ok();
    ok && std::fs::rename(&tmp, &p).is_ok()
}

/// Saves the state; a write error is logged once per process (not on every call)
fn persist(dd: &str, s: &State) {
    static WARNED: AtomicBool = AtomicBool::new(false);
    if !save_state(dd, s) && !WARNED.swap(true, Ordering::Relaxed) {
        log(format!("Scan of existing files: state file {} cannot be written; the scan runs at most once per 24 h per agent start until this is fixed", state_path(dd)));
    }
}

/// Schedule that does not depend on the state file: what the process itself knows about its runs. If the data directory is
/// full or read-only, `last_start` from the file stays 0 and would start a new run (child process, from cursor 0) every tick.
pub struct Sched {
    last_start: std::sync::atomic::AtomicU64,
    fails: std::sync::atomic::AtomicU32,
}

impl Sched {
    pub const fn new() -> Sched {
        Sched { last_start: std::sync::atomic::AtomicU64::new(0), fails: std::sync::atomic::AtomicU32::new(0) }
    }
    /// is a run due at `now`? `st` is the state from the file; `spread` is the per-host offset (seconds)
    pub fn due(&self, now: u64, st: &State, spread: u64) -> bool {
        let last = st.last_start.max(self.last_start.load(Ordering::Relaxed));
        let fails = st.fails.max(self.fails.load(Ordering::Relaxed)).min(MAX_FAIL_SHIFT);
        // every run is followed by at least a day (more after failures); the host offset keeps the hosts of a fleet apart
        now >= last.saturating_add((EVERY_S << fails).saturating_add(spread / 8))
    }
    pub fn started(&self, now: u64) {
        self.last_start.store(now, Ordering::Relaxed);
    }
    /// result of a run; a failure in a row doubles the wait
    pub fn finished(&self, st: &mut State, ok: bool) {
        if ok {
            st.fails = 0;
            self.fails.store(0, Ordering::Relaxed);
        } else {
            st.fails = st.fails.max(self.fails.load(Ordering::Relaxed)).saturating_add(1).min(MAX_FAIL_SHIFT);
            self.fails.store(st.fails, Ordering::Relaxed);
        }
    }
}

static SCHED: Sched = Sched::new();

/// Deterministic per-host offset 0 .. SPREAD_S from the machine id (FNV-1a), so that a fleet that was updated at the same
/// time does not start all scans at the same time. Without a machine id: the host name; without both: 0.
pub fn host_spread(id: &str) -> u64 {
    let id = id.trim();
    if id.is_empty() {
        return 0;
    }
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in id.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    // final mixing: the ids of one fleet often differ only in the last characters
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h % SPREAD_S
}

fn spread() -> u64 {
    static V: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *V.get_or_init(|| {
        let id = ["/etc/machine-id", "/var/lib/dbus/machine-id", "/proc/sys/kernel/hostname"]
            .iter()
            .find_map(|p| fsutil::safe_read_string(p, 256).filter(|s| !s.trim().is_empty()))
            .unwrap_or_default();
        host_spread(&id)
    })
}

static RUNNING: AtomicBool = AtomicBool::new(false);
static FIRST_TICK: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

/// Roots: detected web roots plus the temp folders that exist
pub fn roots(webroots: Vec<String>) -> Vec<String> {
    let mut v = webroots;
    v.extend(TMP_ROOTS.iter().filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())).map(|p| p.to_string()));
    v.sort();
    v.dedup();
    v
}

fn load_ok() -> bool {
    // do not start on a busy host: one-minute load average below the number of cores (`TYROSD_ATREST_LOAD=off` for tests)
    if std::env::var("TYROSD_ATREST_LOAD").is_ok_and(|v| v == "off") {
        return true;
    }
    let la: f64 = std::fs::read_to_string("/proc/loadavg").ok().and_then(|s| s.split_whitespace().next().and_then(|v| v.parse().ok())).unwrap_or(0.0);
    let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) as f64;
    if la >= cores {
        // once per process: the next attempt is made with the next tick
        static WARNED: AtomicBool = AtomicBool::new(false);
        if !WARNED.swap(true, Ordering::Relaxed) {
            log(format!("Scan of existing files postponed: load average {la:.1} is not below {cores:.0} cores (tried again every 10 minutes)"));
        }
        return false;
    }
    true
}

/// start-up grace period (environment `TYROSD_ATREST_WARMUP_S` is for tests and measurements)
fn warmup() -> Duration {
    std::env::var("TYROSD_ATREST_WARMUP_S").ok().and_then(|v| v.parse().ok()).map(Duration::from_secs).unwrap_or(WARMUP)
}

pub fn disabled() -> bool {
    std::env::var("TYROSD_ATREST").is_ok_and(|v| matches!(v.as_str(), "0" | "off" | "false"))
}

/// Called from a periodic loop of the agent (no thread of its own): starts a run when one is due.
pub fn tick(data_dir: &str, spool: &Arc<Spool>, webroots: impl FnOnce() -> Vec<String>) {
    let first = *FIRST_TICK.get_or_init(Instant::now);
    // first run after each start: warm-up plus the per-host offset (the offset is not applied when the warm-up is set by hand)
    let delay = if std::env::var("TYROSD_ATREST_WARMUP_S").is_ok() { warmup() } else { warmup() + Duration::from_secs(spread()) };
    if first.elapsed() < delay || disabled() || STOP.load(Ordering::Relaxed) || RUNNING.load(Ordering::Relaxed) {
        return;
    }
    let st = load_state(data_dir);
    if !SCHED.due(now_s(), &st, spread()) || rules::current(data_dir).is_none() || !load_ok() {
        return;
    }
    let roots = roots(webroots());
    if roots.is_empty() || RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    let (dd, sp) = (data_dir.to_string(), spool.clone());
    let spawned = std::thread::Builder::new().name("atrest".into()).spawn(move || {
        run(&dd, &sp, roots, st);
        RUNNING.store(false, Ordering::SeqCst);
    });
    if spawned.is_err() {
        RUNNING.store(false, Ordering::SeqCst);
    }
}

fn kill(pid: u32) {
    // SAFETY: plain syscall
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGKILL);
    }
}

fn run(dd: &str, spool: &Arc<Spool>, roots: Vec<String>, mut st: State) {
    use std::os::fd::AsRawFd;
    use std::process::{Command, Stdio};
    st.last_start = now_s();
    // in the process as well as in the file: a state file that cannot be written must not cause a run per tick
    SCHED.started(st.last_start);
    persist(dd, &st);
    log(format!("Scan of existing files: {} roots, resume at {}", roots.len(), if st.cursor.is_empty() { "start" } else { &st.cursor }));
    // the real path of the running binary (the process is then named like the agent, which the behaviour rules know);
    // /proc/self/exe as a fallback, also works after an update replaced the binary on disk
    let exe = std::env::current_exe().ok().filter(|p| p.is_file()).unwrap_or_else(|| "/proc/self/exe".into());
    let mut cmd = Command::new(exe);
    cmd.arg("atrest-child").arg("--data-dir").arg(dd).arg("--cursor").arg(&st.cursor);
    for r in &roots {
        cmd.arg("--root").arg(r);
    }
    let child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            log(format!("Scan of existing files: child did not start: {e}"));
            SCHED.finished(&mut st, false);
            persist(dd, &st);
            return;
        }
    };
    let pid = child.id();
    let Some(mut out) = child.stdout.take() else {
        SCHED.finished(&mut st, false);
        persist(dd, &st);
        return;
    };
    let fd = out.as_raw_fd();
    let t0 = Instant::now();
    let mut seen = Instant::now();
    let mut acc: Vec<u8> = Vec::new();
    let mut buf = [0u8; 8192];
    let mut reports: Vec<(String, String, String, String, String)> = Vec::new(); // (rule, severity, title, detail, key)
    let mut extra = 0u64;
    let mut done: Option<Summary> = None;
    let mut error = String::new();
    let mut abandoned = false;
    loop {
        if STOP.load(Ordering::Relaxed) {
            kill(pid);
            abandoned = true;
            break;
        }
        if t0.elapsed() > Duration::from_secs(MAX_SECS + 300) || seen.elapsed() > SILENCE || acc.len() > (8 << 20) {
            log("Scan of existing files: child timed out or silent – stopped".to_string());
            kill(pid);
            abandoned = true;
            break;
        }
        let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd
        let n = unsafe { libc::poll(&mut p, 1, 1000) };
        if n <= 0 {
            continue;
        }
        let r = match out.read(&mut buf) {
            Ok(0) => break,
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        seen = Instant::now();
        acc.extend_from_slice(&buf[..r]);
        while let Some(i) = acc.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = acc.drain(..=i).collect();
            let Ok(m) = serde_json::from_slice::<Msg>(&line) else { continue };
            match m {
                Msg::Cur { path } => {
                    st.cursor = path;
                    persist(dd, &st);
                }
                Msg::Hit { path, sev, rule, detail } => {
                    let key = format!("atrest|{path}|{rule}");
                    if fresh(&mut st, &key) {
                        let title = format!("Malware signature in existing file: {} ({rule})", path.rsplit('/').next().unwrap_or(&path));
                        if reports.len() < MAX_REPORTS {
                            reports.push(("malware_at_rest".into(), sev, title, format!("{detail}\nFound by the scheduled scan of existing files"), key));
                        } else {
                            extra += 1;
                        }
                    }
                }
                Msg::Hash { path, detail, .. } => {
                    let key = format!("atrest-hash|{path}");
                    if fresh(&mut st, &key) {
                        let title = format!("Known malware (hash) in existing file: {}", path.rsplit('/').next().unwrap_or(&path));
                        if reports.len() < MAX_REPORTS {
                            reports.push(("malware_hash".into(), "critical".into(), title, format!("{detail}\nFound by the scheduled scan of existing files"), key));
                        } else {
                            extra += 1;
                        }
                    }
                }
                Msg::Done(s) => done = Some(s),
                Msg::Error { msg } => error = msg,
            }
        }
    }
    drop(out);
    if !abandoned {
        // the child ends by itself after "done"; do not wait longer than a few seconds
        let w = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => break,
                Ok(None) if w.elapsed() > Duration::from_secs(10) => {
                    kill(pid);
                    break;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(200)),
            }
        }
    } else {
        // reap in the background-free way: a killed child normally ends at once; a child stuck in an uninterruptible
        // read is left behind (it is reaped when the agent ends)
        std::thread::sleep(Duration::from_millis(300));
        let _ = child.try_wait();
    }
    for (rule, sev, title, detail, key) in reports {
        let _ = spool.push(
            tyrosd_core::now_ns(),
            pb::envelope::Body::Detection(pb::Detection { rule, severity: sev, title, detail, pid: 0, exe: String::new(), proc_chain: Vec::new(), key, chain: String::new() }),
        );
    }
    if extra > 0 {
        let _ = spool.push(
            tyrosd_core::now_ns(),
            pb::envelope::Body::Detection(pb::Detection {
                rule: "malware_at_rest".into(),
                severity: "high".into(),
                title: format!("{extra} more existing files with malware signatures"),
                detail: format!("The scan of existing files found {extra} further files (only the first {MAX_REPORTS} are listed individually)."),
                pid: 0,
                exe: String::new(),
                proc_chain: Vec::new(),
                key: format!("atrest|summary|{}", now_s() / 86400),
                chain: String::new(),
            }),
        );
    }
    match done {
        Some(s) => {
            if s.complete {
                st.cursor.clear();
                st.cycles += 1;
            }
            st.last_done = now_s();
            log(format!(
                "Scan of existing files done: {} files ({} MB), {} entries, {} YARA / {} hash hits, {} s, {} ({}); rules {}{}, child RSS {} → {} MB (peak {} MB)",
                s.files,
                s.bytes >> 20,
                s.entries,
                s.hits,
                s.hash_hits,
                s.ms / 1000,
                if s.complete { "walk complete".to_string() } else { format!("stopped: {}", s.stopped) },
                if s.complete { "next cycle from the start" } else { "continues at the saved position" },
                s.rules,
                if s.extended { " (extended)" } else { "" },
                s.rss_before_kb >> 10,
                s.rss_loaded_kb >> 10,
                s.rss_peak_kb >> 10
            ));
            st.last = Some(s);
            SCHED.finished(&mut st, true);
        }
        None => {
            log(format!("Scan of existing files ended without result{}", if error.is_empty() { String::new() } else { format!(": {error}") }));
            // killed (e.g. by the OOM killer), timed out, rules do not load: the next try comes later (doubling, at most 8 days);
            // a stop of the agent is not a failure
            if !STOP.load(Ordering::Relaxed) {
                SCHED.finished(&mut st, false);
            }
        }
    }
    st.reported.retain(|_, t| now_s().saturating_sub(*t) < REPORT_AGAIN_S);
    while st.reported.len() > 1000 {
        let k = st.reported.keys().next().cloned();
        if let Some(k) = k {
            st.reported.remove(&k);
        }
    }
    persist(dd, &st);
}

/// true if this finding was not reported within the last 7 days (and records it)
fn fresh(st: &mut State, key: &str) -> bool {
    let now = now_s();
    if st.reported.get(key).is_some_and(|t| now.saturating_sub(*t) < REPORT_AGAIN_S) {
        return false;
    }
    st.reported.insert(key.to_string(), now);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tyrosd_yara::hashlist::{encode, Entry};

    const RULES: &str = r#"rule t_marker { meta: score = 85 strings: $a = "TYROSEC-TEST-MARKER-0001" condition: $a }"#;
    const MARK: &[u8] = b"<?php // TYROSEC-TEST-MARKER-0001 harmless test text\n";

    fn engine() -> Engine {
        let meta = vec![tyrosd_yara::Meta { name: "t_marker".into(), score: 85, category: "webshell".into(), source: "test".into(), ..Default::default() }];
        Engine::compile(RULES, "r1", meta).unwrap()
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("tyrosd-atrest-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn put(p: &Path, data: &[u8]) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }

    fn opts(root: &Path) -> Opts {
        Opts { duty_pct: 100, ..Opts::new(vec![root.to_str().unwrap().to_string()], String::new()) }
    }

    fn run_walk(o: &Opts, hl: Option<&HashList>) -> (Summary, Vec<Msg>) {
        let e = engine();
        let mut msgs = Vec::new();
        let s = walk(o, Some(&e), hl, &|| false, &mut |m| msgs.push(m));
        (s, msgs)
    }

    fn hit_paths(m: &[Msg]) -> Vec<String> {
        m.iter().filter_map(|m| if let Msg::Hit { path, .. } = m { Some(path.rsplit('/').next().unwrap().to_string()) } else { None }).collect()
    }

    #[test]
    fn finds_marker_in_code_files_only() {
        let d = tmp("find");
        put(&d.join("app/shell.php"), MARK);
        put(&d.join("app/clean.php"), b"<?php echo 1;\n");
        put(&d.join("app/notes.txt"), MARK); // not executable type: not looked at
        put(&d.join("app/x.js"), b"// TYROSEC-TEST-MARKER-0001\n");
        put(&d.join("app/img.png"), MARK);
        let (s, m) = run_walk(&opts(&d), None);
        let mut h = hit_paths(&m);
        h.sort();
        assert_eq!(h, vec!["shell.php", "x.js"]);
        assert!(s.complete);
        assert_eq!(s.files, 3); // shell.php, clean.php, x.js
        // detail names path and rule, no file content
        let det = m.iter().find_map(|m| if let Msg::Hit { detail, .. } = m { Some(detail.clone()) } else { None }).unwrap();
        assert!(det.contains("t_marker") && !det.contains("harmless test text"));
    }

    #[test]
    fn data_and_upload_folders() {
        let d = tmp("data");
        put(&d.join("data/user/a.php"), MARK); // data folder: skipped
        put(&d.join("node_modules/p/a.php"), MARK);
        put(&d.join("wp-content/uploads/2026/shell.php"), MARK); // PHP in uploads: scanned
        put(&d.join("wp-content/uploads/2026/x.js"), MARK); // js in uploads: not
        put(&d.join("wp-content/uploads/2026/run.sh"), MARK);
        put(&d.join("wp-content/themes/t/x.js"), MARK);
        let (_, m) = run_walk(&opts(&d), None);
        let mut h = hit_paths(&m);
        h.sort();
        assert_eq!(h, vec!["shell.php", "x.js"]);
        assert!(m.iter().any(|m| matches!(m, Msg::Hit { path, .. } if path.contains("/themes/"))));
    }

    #[test]
    fn elf_by_magic_with_exec_bit_and_in_tmp() {
        let d = tmp("elf");
        let mut elf = b"\x7fELF".to_vec();
        elf.extend_from_slice(&[0u8; 100]);
        elf.extend_from_slice(b"TYROSEC-TEST-MARKER-0001");
        put(&d.join("bin/tool"), &elf);
        std::fs::set_permissions(d.join("bin/tool"), std::fs::Permissions::from_mode(0o755)).unwrap();
        put(&d.join("bin/data.bin"), &elf); // no exec bit, outside tmp: skipped
        let mut notelf = vec![b'x'; 100];
        notelf.extend_from_slice(b"TYROSEC-TEST-MARKER-0001");
        put(&d.join("bin/script"), &notelf);
        std::fs::set_permissions(d.join("bin/script"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let (_, m) = run_walk(&opts(&d), None);
        assert_eq!(hit_paths(&m), vec!["tool"]);
    }

    #[test]
    fn hash_list_match_and_no_match() {
        let d = tmp("hash");
        put(&d.join("a.php"), b"<?php echo 'known sample';\n");
        put(&d.join("b.php"), b"<?php echo 'other';\n");
        use sha2::Digest;
        let digest: [u8; 32] = sha2::Sha256::digest(b"<?php echo 'known sample';\n").into();
        let hp = d.join("../").join(format!("hl-{}.bin", std::process::id()));
        std::fs::write(&hp, encode(&["TestList".into()], &[Entry { sha256: digest, source: 0, kind: 2, family: "TestFam".into() }]).unwrap()).unwrap();
        let hl = HashList::open(&hp).unwrap();
        let (s, m) = run_walk(&opts(&d), Some(&hl));
        let h: Vec<_> = m.iter().filter_map(|m| if let Msg::Hash { path, family, detail } = m { Some((path.clone(), family.clone(), detail.clone())) } else { None }).collect();
        assert_eq!(h.len(), 1);
        assert!(h[0].0.ends_with("/a.php") && h[0].1 == "TestFam" && h[0].2.contains("TestList") && h[0].2.contains(&digest.iter().map(|b| format!("{b:02x}")).collect::<String>()));
        assert_eq!(s.hash_hits, 1);
        // without the list nothing is reported
        let (_, m2) = run_walk(&opts(&d), None);
        assert!(!m2.iter().any(|m| matches!(m, Msg::Hash { .. })));
        let _ = std::fs::remove_file(hp);
    }

    #[test]
    fn limits_and_resume_cover_every_file_once() {
        let d = tmp("resume");
        for i in 0..40 {
            put(&d.join(format!("d{}/f{i:02}.php", i % 5)), MARK);
        }
        put(&d.join("z/last.php"), MARK);
        let mut seen: Vec<String> = Vec::new();
        let mut cursor = String::new();
        let mut runs = 0;
        loop {
            runs += 1;
            let mut o = opts(&d);
            o.max_files = 7;
            o.cursor = cursor.clone();
            let (s, m) = run_walk(&o, None);
            seen.extend(m.iter().filter_map(|m| if let Msg::Hit { path, .. } = m { Some(path.clone()) } else { None }));
            if s.complete {
                break;
            }
            assert_eq!(s.stopped, "files");
            cursor = m.iter().rev().find_map(|m| if let Msg::Cur { path } = m { Some(path.clone()) } else { None }).unwrap();
            assert!(!cursor.is_empty());
            assert!(runs < 20);
        }
        assert!(runs >= 5);
        let mut u = seen.clone();
        u.sort();
        u.dedup();
        assert_eq!(seen.len(), 41, "every file exactly once: {seen:?}");
        assert_eq!(u.len(), 41);
    }

    #[test]
    fn entry_and_time_limits_and_stop_flag() {
        let d = tmp("limits");
        for i in 0..30 {
            put(&d.join(format!("f{i:02}.php")), MARK);
        }
        let mut o = opts(&d);
        o.max_entries = 10;
        let (s, _) = run_walk(&o, None);
        assert!(!s.complete && s.stopped == "entries" && s.entries == 10);
        // stop flag: ends between two entries, reports no completion
        let e = engine();
        let n = std::cell::Cell::new(0);
        let mut msgs = Vec::new();
        let s = walk(&opts(&d), Some(&e), None, &|| { n.set(n.get() + 1); n.get() > 5 }, &mut |m| msgs.push(m));
        assert!(!s.complete && s.stopped == "stop");
        assert!(s.files < 30);
        // time limit
        let mut o = opts(&d);
        o.max_secs = 0;
        let (s, _) = run_walk(&o, None);
        assert!(!s.complete && s.stopped == "time");
    }

    #[test]
    fn size_limits_symlinks_fifo_and_special_files() {
        let d = tmp("hard");
        // too large for a web file (2 MiB): skipped, not read
        let mut big = MARK.to_vec();
        big.resize((MAX_WEB + 10) as usize, b' ');
        put(&d.join("big.php"), &big);
        // symbolic link to a file with the marker and to a directory: never followed
        let outside = tmp("hard-out");
        put(&outside.join("o.php"), MARK);
        std::os::unix::fs::symlink(outside.join("o.php"), d.join("link.php")).unwrap();
        std::os::unix::fs::symlink(&outside, d.join("linkdir")).unwrap();
        // FIFO with a code name: neither opened nor blocking
        let c = std::ffi::CString::new(d.join("fifo.php").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        // sparse 1 GB file: skipped by the size check without reading
        let f = std::fs::File::create(d.join("huge.php")).unwrap();
        f.set_len(1 << 30).unwrap();
        put(&d.join("ok.php"), MARK);
        let t = Instant::now();
        let (s, m) = run_walk(&opts(&d), None);
        assert!(t.elapsed() < Duration::from_secs(10));
        assert_eq!(hit_paths(&m), vec!["ok.php"]);
        assert!(s.complete);
    }

    #[test]
    fn tmp_root_scripts_and_private_dirs() {
        // the TMP_ROOTS names are fixed, so only the cursor logic and kinds are tested here
        assert_eq!(cursor_comp("/a/b/c.php", "/a"), Some("b"));
        assert_eq!(cursor_comp("/a/b/c.php", "/a/b"), Some("c.php"));
        assert_eq!(cursor_comp("/ab/c.php", "/a"), None);
        assert_eq!(cursor_comp("", "/a"), None);
        assert_eq!(cursor_comp("/a", "/a"), None);
    }

    #[test]
    fn state_roundtrip_and_report_dedupe() {
        let d = tmp("state");
        let dd = d.to_str().unwrap();
        assert!(load_state(dd).cursor.is_empty());
        let mut st = State { cursor: "/var/www/a.php".into(), cycles: 2, ..Default::default() };
        assert!(fresh(&mut st, "k1"));
        assert!(!fresh(&mut st, "k1"));
        save_state(dd, &st);
        let l = load_state(dd);
        assert_eq!(l.cursor, "/var/www/a.php");
        assert!(!l.reported.is_empty() && l.cycles == 2);
        // damaged state file → defaults
        std::fs::write(d.join("atrest.json"), b"{not json").unwrap();
        assert!(load_state(dd).cursor.is_empty());
        let mode = {
            save_state(dd, &st);
            std::fs::metadata(d.join("atrest.json")).unwrap().permissions().mode() & 0o777
        };
        assert_eq!(mode, 0o600);
    }

    /// H1: the state file cannot be written (directory missing = same effect as disk full / read-only for root):
    /// at most one start per window, also with the file always saying "never started"
    #[test]
    fn unwritable_state_file_does_not_cause_a_run_per_tick() {
        let dd = "/nonexistent-tyrosd-dir/for/test";
        assert!(!save_state(dd, &State::default()));
        let sched = Sched::new();
        let t0 = 1_800_000_000u64;
        let mut starts = Vec::new();
        // a tick every 10 minutes for 3 days; the "file" is always empty because it cannot be written
        for i in 0..(3 * 144) {
            let now = t0 + i * 600;
            let st = load_state(dd);
            assert_eq!(st.last_start, 0);
            if sched.due(now, &st, 0) {
                sched.started(now);
                starts.push(now);
            }
        }
        // starts at t0, t0+1d, t0+2d (at the first tick on or after 24 h): never more than one per 24 h
        assert_eq!(starts.len(), 3, "{starts:?}");
        assert!(starts.windows(2).all(|w| w[1] - w[0] >= EVERY_S));
    }

    #[test]
    fn failures_double_the_wait_up_to_the_limit() {
        let sched = Sched::new();
        let mut st = State { last_start: 1_000_000, ..Default::default() };
        assert!(sched.due(1_000_000 + EVERY_S, &st, 0));
        sched.finished(&mut st, false);
        assert_eq!(st.fails, 1);
        assert!(!sched.due(1_000_000 + EVERY_S, &st, 0) && sched.due(1_000_000 + 2 * EVERY_S, &st, 0));
        for _ in 0..10 {
            sched.finished(&mut st, false);
        }
        assert_eq!(st.fails, MAX_FAIL_SHIFT);
        assert!(!sched.due(1_000_000 + 7 * EVERY_S, &st, 0) && sched.due(1_000_000 + 8 * EVERY_S, &st, 0));
        sched.finished(&mut st, true);
        assert_eq!(st.fails, 0);
        assert!(sched.due(1_000_000 + EVERY_S, &st, 0));
        // an OOM-killed child (failure) is never restarted within the hour
        sched.finished(&mut st, false);
        assert!(!sched.due(1_000_000 + 3600, &st, 0));
    }

    /// M2: deterministic, in range, different ids give different values
    #[test]
    fn host_spread_is_deterministic_in_range_and_varies() {
        let a = host_spread("0123456789abcdef0123456789abcdef\n");
        assert_eq!(a, host_spread("0123456789abcdef0123456789abcdef"));
        assert!(a < SPREAD_S);
        assert_eq!(host_spread(""), 0);
        let mut v: Vec<u64> = (0..200).map(|i| host_spread(&format!("0123456789abcdef0123456789abcd{i:02x}"))).collect();
        assert!(v.iter().all(|x| *x < SPREAD_S));
        v.sort();
        v.dedup();
        assert!(v.len() > 190, "{}", v.len());
        // spread over the whole range, not clustered
        assert!(*v.first().unwrap() < SPREAD_S / 8 && *v.last().unwrap() > SPREAD_S * 7 / 8);
        // a later run is spaced a day plus a part of the offset
        let sched = Sched::new();
        let st = State { last_start: 5_000_000, ..Default::default() };
        assert!(!sched.due(5_000_000 + EVERY_S + 1798, &st, 14_399) && sched.due(5_000_000 + EVERY_S + 1799, &st, 14_399));
    }

    /// M1: 300 large files with exec bit that are not ELF: only the magic is read
    #[test]
    fn non_elf_exec_files_cost_four_bytes_each() {
        let d = tmp("m1");
        for i in 0..300 {
            let p = d.join(format!("bin/f{i:03}"));
            put(&p, &vec![b'x'; 1 << 20]);
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let (s, m) = run_walk(&opts(&d), None);
        assert!(s.complete);
        assert_eq!(s.files, 300, "every opened file counts");
        assert_eq!(s.bytes, 300 * 4);
        assert!(hit_paths(&m).is_empty());
        // the byte limit stops the run and the walk resumes
        let mut elf = b"\x7fELF".to_vec();
        elf.resize(100_000, 0);
        for i in 0..20 {
            let p = d.join(format!("elf/e{i:02}"));
            put(&p, &elf);
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut o = opts(&d);
        o.max_bytes = 300_000;
        let (s, _) = run_walk(&o, None);
        assert!(!s.complete && s.stopped == "bytes", "{}", s.stopped);
        assert!(s.bytes < 300_000 + 100_000 + 1200);
    }

    /// M3: the child raises its own OOM score (works in /proc of the container)
    #[test]
    fn oom_score_adj_is_set() {
        assert!(set_oom_score_adj("/proc/self/oom_score_adj", 1000));
        let v = std::fs::read_to_string("/proc/self/oom_score_adj").unwrap();
        assert_eq!(v.trim(), "1000");
        // errors are tolerated
        assert!(!set_oom_score_adj("/nonexistent/oom_score_adj", 1000));
    }

    #[test]
    fn messages_roundtrip() {
        let m = Msg::Hit { path: "/x".into(), sev: "high".into(), rule: "r".into(), detail: "d".into() };
        let j = serde_json::to_string(&m).unwrap();
        assert!(j.contains("\"t\":\"hit\""));
        assert_eq!(serde_json::from_str::<Msg>(&j).unwrap(), m);
        let d = Msg::Done(Summary { files: 3, complete: true, ..Default::default() });
        assert_eq!(serde_json::from_str::<Msg>(&serde_json::to_string(&d).unwrap()).unwrap(), d);
    }
}
