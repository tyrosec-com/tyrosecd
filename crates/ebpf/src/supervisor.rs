//! The agent side of the eBPF sensors: starts the helper process when the policy allows it, reads its frames, parses
//! the events, watches the helper and switches everything off when something is wrong: for good on this kernel when the
//! kernel refuses (verifier, BTF) or reports trouble twice, for a growing pause when the budget is exceeded, the helper is
//! unstable or the kernel reports trouble once.
//! Fail-open rule: whatever happens here (verifier says no, helper dies, too many events lost, too much CPU or memory,
//! the kernel reports a bug or lockup, no frame for 20 s), the agent keeps running exactly like version 0.9.19: the older sources
//! (proc connector, fanotify, /proc) are never switched off and never depend on this module.

use crate::events::parse_batch;
use crate::policy::{self, AutoOff, Decision};
use crate::sensor::Handler;
use crate::wire::*;
use std::collections::VecDeque;
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::Arc;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Limits that pause the sensors automatically (plan decision 10: budget < 1 % CPU / < 32 MB, off at 2 % / 64 MB).
/// A budget breach PAUSES with a growing delay and tries again - it is no permanent switch-off: a local user can
/// produce load, so the sensors must not be switchable off for good by load (review M3).
#[derive(Clone, Debug)]
pub struct Budget {
    pub cpu_pct: f64,
    pub rss_kb: u64,
    pub loss_pct: f64,
    /// window for loss and CPU (seconds)
    pub window_s: u64,
    pub restarts_per_hour: usize,
    pub silence_s: u64,
    /// the agent's own cost of the sensors: time spent handling events, percent of one core over the window
    pub agent_cpu_pct: f64,
    /// growth of the agent's resident memory since the sensors were started (kB)
    pub agent_rss_kb: u64,
    /// first pause after a breach (seconds); every further breach in a row triples it, up to `pause_max_s`
    pub pause_base_s: u64,
    pub pause_max_s: u64,
}

impl Default for Budget {
    fn default() -> Self {
        Budget {
            cpu_pct: 2.0,
            rss_kb: 64 * 1024,
            loss_pct: 5.0,
            window_s: 300,
            restarts_per_hour: 3,
            silence_s: 20,
            agent_cpu_pct: 2.0,
            agent_rss_kb: 64 * 1024,
            pause_base_s: 600,
            pause_max_s: 6 * 3600,
        }
    }
}

/// Pause after the `n`-th breach in a row (0-based): base, 3x, 9x ... up to the maximum
pub fn pause_secs(b: &Budget, n: u32) -> u64 {
    b.pause_base_s.saturating_mul(3u64.saturating_pow(n.min(10))).min(b.pause_max_s)
}

/// A started helper
pub struct Worker {
    pub rd: Box<dyn Read + Send>,
    pub pid: u32,
    pub kill: Box<dyn Fn() + Send>,
}

pub trait Spawner: Send {
    fn spawn(&mut self, cfg: &WorkerCfg) -> std::io::Result<Worker>;
}

/// Starts `<this program> ebpf-worker --config <json>`
pub struct ProcessSpawner;

impl Spawner for ProcessSpawner {
    fn spawn(&mut self, cfg: &WorkerCfg) -> std::io::Result<Worker> {
        use std::os::unix::process::CommandExt;
        let mut cmd = std::process::Command::new("/proc/self/exe");
        cmd.arg0("tyrosecd").arg("ebpf-worker").arg("--config").arg(serde_json::to_string(cfg).unwrap_or_default());
        cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null());
        let mut child = cmd.spawn()?;
        let pid = child.id();
        let rd = child.stdout.take().ok_or_else(|| std::io::Error::other("no pipe"))?;
        // reaping: a helper that is killed must not stay a zombie
        let child = std::sync::Arc::new(Mutex::new(child));
        let c2 = child.clone();
        std::thread::Builder::new().name("ebpf-reap".into()).spawn(move || loop {
            std::thread::sleep(Duration::from_millis(500));
            let Ok(mut g) = c2.lock() else { return };
            if matches!(g.try_wait(), Ok(Some(_)) | Err(_)) {
                return;
            }
        })?;
        let kill = Box::new(move || {
            if let Ok(mut g) = child.lock() {
                let _ = g.kill();
            }
        });
        Ok(Worker { rd: Box::new(rd), pid, kill })
    }
}

pub struct Hooks {
    /// established TCP connections as (ip, port) for the comparison with the kernel's connect events
    pub snapshot: Option<Box<dyn Fn() -> Vec<(String, u16)> + Send>>,
    /// `(kind, detail)` for the agent's lifecycle messages (e.g. `ebpf_on`, `ebpf_off`)
    pub notify: Box<dyn Fn(&str, &str) + Send>,
    /// Kernel health since the last call: `Some(reason)` = the kernel reports trouble (see `taint_watch`); `None` = fine or
    /// unreadable. Not text from the kernel log: that is partly chosen by local users (process names).
    pub trouble: Box<dyn FnMut() -> Option<String> + Send>,
}

static STATUS: Mutex<Option<serde_json::Value>> = Mutex::new(None);

/// The running state for the inventory (`ebpf.run`); `None` while the supervisor never ran
pub fn status() -> Option<serde_json::Value> {
    STATUS.lock().ok().and_then(|g| g.clone())
}

fn set_status(v: serde_json::Value) {
    if let Ok(mut g) = STATUS.lock() {
        *g = Some(v);
    }
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Stop,
    PolicyChanged,
    Exited,
    Silent,
    /// will not get better by trying again (verifier, no BTF, kernel trouble): off for good on this kernel
    Fatal(String),
    /// a one-time failure (no memory for the attach, process limit at the start): counted like a helper that died
    Transient(String),
    /// budget breach: pause with growing delay, then try again
    Budget(String),
    /// the kernel reports trouble (taint bits): pause; a second one that is no soft lockup in the same run is permanent
    Trouble(String),
}

/// Attach and start failures that say "not now" and not "never"
fn is_transient(r: &str) -> bool {
    r.starts_with("spawn:")
        || (r.starts_with("attach_failed") && ["ENOMEM", "Cannot allocate", "EBUSY", "busy", "EAGAIN", "temporarily", "EMFILE", "Too many open files"].iter().any(|m| r.contains(m)))
}

pub struct Supervisor {
    pub data_dir: String,
    pub budget: Budget,
    pub spawner: Box<dyn Spawner>,
    /// current decision (policy + probe), asked every few seconds
    pub decide: Box<dyn FnMut() -> Decision + Send>,
    pub hooks: Hooks,
    pub kernel: String,
    /// lab only: partial helper configuration (JSON) merged over the defaults
    pub tune: Option<serde_json::Value>,
}

struct Window {
    at: Instant,
    ok: u64,
    full: u64,
    cpu_ms: u64,
    uptime_s: u64,
    /// the agent's time spent handling events (cumulative, milliseconds)
    agent_ms: u64,
    /// events the agent dropped because it was behind (cumulative)
    dropped: u64,
}

/// Evaluates the budget over a window of statistic frames. `Some(reason)` = pause.
fn check_budget(b: &Budget, w: &VecDeque<Window>, rss_kb: u64, agent_rss_delta_kb: u64) -> Option<String> {
    if rss_kb > b.rss_kb {
        return Some(format!("memory:{rss_kb}kB"));
    }
    if agent_rss_delta_kb > b.agent_rss_kb {
        return Some(format!("agent_memory:{agent_rss_delta_kb}kB"));
    }
    let (first, last) = (w.front()?, w.back()?);
    let wall = last.at.duration_since(first.at);
    if wall < Duration::from_secs(b.window_s) {
        return None;
    }
    let ok = last.ok.saturating_sub(first.ok);
    let full = last.full.saturating_sub(first.full);
    // events lost in the kernel (ring full) and events the agent could not take
    let lost = full + last.dropped.saturating_sub(first.dropped);
    if ok + full >= 200 && (lost as f64) * 100.0 / ((ok + full) as f64) > b.loss_pct {
        return Some(format!("loss:{:.1}%", lost as f64 * 100.0 / (ok + full) as f64));
    }
    let dt = last.uptime_s.saturating_sub(first.uptime_s).max(1) as f64;
    let cpu = last.cpu_ms.saturating_sub(first.cpu_ms) as f64 / 10.0 / dt; // percent of one core
    if cpu > b.cpu_pct {
        return Some(format!("cpu:{cpu:.1}%"));
    }
    let acpu = last.agent_ms.saturating_sub(first.agent_ms) as f64 / 10.0 / wall.as_secs_f64().max(1.0);
    if acpu > b.agent_cpu_pct {
        return Some(format!("agent_cpu:{acpu:.1}%"));
    }
    None
}

/// Resident memory of this process in kB (0 = unknown)
fn own_rss_kb() -> u64 {
    std::fs::read_to_string("/proc/self/statm").ok().and_then(|s| s.split_whitespace().nth(1).and_then(|x| x.parse::<u64>().ok())).map(|p| p * 4).unwrap_or(0)
}

/// Frames waiting between the reader thread and the handler: a handler that is behind makes the reader DROP event frames
/// (counted) instead of letting them pile up in the agent's memory (review M4)
const CHANNEL_FRAMES: usize = 256;

/// Number of events in a batch (only the size fields are read)
fn count_events(mut b: &[u8]) -> u64 {
    let mut n = 0;
    while b.len() >= 8 {
        let size = u32::from_ne_bytes([b[4], b[5], b[6], b[7]]) as usize;
        if size < 8 || size > b.len() {
            break;
        }
        n += 1;
        b = &b[size..];
    }
    n
}

/// Frames with integrity events (module, bpf, memfd) that did not fit into the full main queue wait here (review N4): a flood of
/// program starts must not take the rare, important events with it. Small, and drained first.
const PRIO_FRAMES: usize = 64;

/// The integrity events (kinds 5..=7) of a batch, in their order, as a batch of their own
fn integrity_part(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while b.len() >= 8 {
        let kind = u32::from_ne_bytes([b[0], b[1], b[2], b[3]]);
        let size = u32::from_ne_bytes([b[4], b[5], b[6], b[7]]) as usize;
        if size < 8 || size > b.len() {
            break;
        }
        if (crate::events::EV_MODULE..=crate::events::EV_MEMFD).contains(&kind) {
            out.extend_from_slice(&b[..size]);
        }
        b = &b[size..];
    }
    out
}

enum Msg {
    Frame(u8, Vec<u8>),
    End,
}

/// Reads frames from the helper and hands them on. Event frames are dropped (and counted) when the queue is full; control
/// frames (ready, statistics, fatal) always get through.
fn pump(mut rd: Box<dyn Read + Send>, tx: SyncSender<Msg>, prio: SyncSender<Msg>, dropped: Arc<AtomicU64>) {
    loop {
        match read_frame(&mut rd) {
            Ok(Some((t, p))) => {
                if t == T_EVENTS {
                    let n = count_events(&p);
                    match tx.try_send(Msg::Frame(t, p)) {
                        Ok(()) => {}
                        Err(TrySendError::Full(Msg::Frame(_, p))) => {
                            // the integrity events of the dropped frame still get through, on the small second lane
                            let keep = integrity_part(&p);
                            let kept = if keep.is_empty() { 0 } else { count_events(&keep) };
                            if kept > 0 && prio.try_send(Msg::Frame(T_EVENTS, keep)).is_err() {
                                dropped.fetch_add(n.max(1), Ordering::Relaxed);
                            } else {
                                dropped.fetch_add(n.saturating_sub(kept), Ordering::Relaxed);
                            }
                        }
                        Err(TrySendError::Full(_)) => {}
                        Err(TrySendError::Disconnected(_)) => return,
                    }
                } else if tx.send(Msg::Frame(t, p)).is_err() {
                    return;
                }
            }
            _ => {
                // the end is also announced by the closing of the channel; a full queue must not block this
                let _ = tx.try_send(Msg::End);
                return;
            }
        }
    }
}

impl Supervisor {
    pub fn run(mut self, stop: &AtomicBool) {
        let mut restarts: VecDeque<Instant> = VecDeque::new();
        let mut backoff = 5u64;
        let mut handler = Handler::new(&self.data_dir, self.hooks.snapshot.take());
        let mut state = serde_json::json!({"state": "off", "why": "starting"});
        set_status(state.clone());
        let mut prev_why = String::new();
        // budget breaches in a row and the end of the current pause
        let mut trips: u32 = 0;
        // kernel trouble other than a soft lockup so far in this run (a second one switches off for good, review N3)
        let mut strikes: u32 = 0;
        let mut paused_until: Option<Instant> = None;
        while !stop.load(Ordering::Relaxed) {
            if let Some(t) = paused_until {
                if Instant::now() < t {
                    sleep_stop(stop, 2);
                    continue;
                }
                paused_until = None;
            }
            let mut dec = (self.decide)();
            // whatever the decision says: after an automatic switch-off on this kernel nothing starts again
            let mem = AUTO_OFF_MEM.lock().ok().and_then(|g| g.get(&self.data_dir).cloned());
            if dec.run && policy::read_auto_off(&self.data_dir).or(mem).is_some_and(|a| a.kernel == self.kernel) {
                dec = Decision { why_not: "auto_off".into(), ..Default::default() };
            }
            if !dec.run {
                if dec.why_not != prev_why {
                    state = serde_json::json!({"state": "off", "why": dec.why_not, "at": now()});
                    set_status(state.clone());
                    prev_why = dec.why_not.clone();
                }
                sleep_stop(stop, 5);
                continue;
            }
            prev_why.clear();
            let mut cfg = WorkerCfg { sensors: dec.sensors.clone(), parent_pid: std::process::id(), ..WorkerCfg::default() };
            if let Some(t) = &self.tune {
                if let Ok(mut v) = serde_json::to_value(&cfg) {
                    if let (Some(o), Some(tt)) = (v.as_object_mut(), t.as_object()) {
                        for (k, x) in tt {
                            o.insert(k.clone(), x.clone());
                        }
                    }
                    if let Ok(c) = serde_json::from_value(v) {
                        cfg = c;
                    }
                }
            }
            tyrosd_core::kernelsrc::set_mode(if dec.live { tyrosd_core::kernelsrc::LIVE } else { tyrosd_core::kernelsrc::SHADOW });
            let t0 = Instant::now();
            let mut outcome = match self.spawner.spawn(&cfg) {
                Ok(w) => self.serve(w, &cfg, &dec, &mut handler, stop),
                Err(e) => Outcome::Fatal(format!("spawn:{e}")),
            };
            tyrosd_core::kernelsrc::set_mode(tyrosd_core::kernelsrc::OFF);
            if let Outcome::Fatal(r) = &outcome {
                if is_transient(r) {
                    outcome = Outcome::Transient(r.clone());
                }
            }
            // a long calm run forgives earlier breaches
            if t0.elapsed() > Duration::from_secs(6 * 3600) {
                trips = 0;
            }
            match outcome {
                Outcome::Stop => break,
                Outcome::PolicyChanged => {
                    (self.hooks.notify)("ebpf_off", "policy");
                    sleep_stop(stop, 1);
                }
                Outcome::Fatal(r) => {
                    // reasons that will not get better by trying again: stay off on this kernel until reset
                    self.auto_off(&r);
                    state = serde_json::json!({"state": "auto_off", "why": r, "at": now()});
                    set_status(state.clone());
                    prev_why = "auto_off".into();
                }
                Outcome::Budget(r) => {
                    // load (also load a local user can make) is no reason for a permanent switch-off: pause, then try again
                    paused_until = Some(self.pause(&mut handler, &mut trips, &r, &mut state));
                }
                Outcome::Trouble(r) => {
                    // a soft lockup also happens on overbooked VMs and an oops can come from a foreign driver: pause first;
                    // a second report of a worse kind in the same run is no accident any more: off for good on this kernel
                    if !r.contains("soft_lockup") || r.contains("oops_or_bug") || r.contains("machine_check") || r.contains("bad_page") {
                        strikes += 1;
                    }
                    if strikes >= 2 {
                        let r = format!("kernel_trouble:{}", r.chars().take(100).collect::<String>());
                        self.auto_off(&r);
                        state = serde_json::json!({"state": "auto_off", "why": r, "at": now()});
                        set_status(state.clone());
                        prev_why = "auto_off".into();
                    } else {
                        paused_until = Some(self.pause(&mut handler, &mut trips, &format!("kernel_trouble:{}", r.chars().take(100).collect::<String>()), &mut state));
                    }
                }
                Outcome::Exited | Outcome::Silent | Outcome::Transient(_) => {
                    let t = Instant::now();
                    restarts.push_back(t);
                    while restarts.front().is_some_and(|x| x.elapsed() > Duration::from_secs(3600)) {
                        restarts.pop_front();
                    }
                    RESTARTS.fetch_add(1, Ordering::Relaxed);
                    if restarts.len() > self.budget.restarts_per_hour {
                        // a helper that keeps dying (also killed by the OOM killer under memory pressure a user makes) is no
                        // reason for a permanent switch-off either: growing pause, the older sources go on (review F3)
                        restarts.clear();
                        backoff = 5;
                        paused_until = Some(self.pause(&mut handler, &mut trips, "helper_unstable", &mut state));
                    } else {
                        state = serde_json::json!({"state": "restarting", "why": format!("{outcome:?}"), "restarts_1h": restarts.len()});
                        set_status(state.clone());
                        sleep_stop(stop, backoff);
                        backoff = (backoff * 2).min(120);
                    }
                }
            }
        }
        tyrosd_core::kernelsrc::set_mode(tyrosd_core::kernelsrc::OFF);
        tyrosd_core::chain::set_enabled(false);
        set_status(serde_json::json!({"state": "off", "why": "agent_stopping"}));
    }

    /// Starts a pause with growing delay; names the cause (who started the most programs) in the status and the trial log
    fn pause(&self, handler: &mut Handler, trips: &mut u32, reason: &str, state: &mut serde_json::Value) -> Instant {
        let secs = pause_secs(&self.budget, *trips);
        *trips = trips.saturating_add(1);
        BUDGET_PAUSES.fetch_add(1, Ordering::Relaxed);
        let top = handler.note_pause(reason);
        *state = serde_json::json!({"state": "paused", "why": reason, "pause_s": secs, "breaches_in_a_row": *trips, "at": now(), "top_sources": top});
        set_status(state.clone());
        // no program names in the message to the server (chosen by whoever starts them): the user and the rate
        let who = top.first().map(|t| format!(" top_uid={}:{}", t.uid, t.execs)).unwrap_or_default();
        (self.hooks.notify)("ebpf_off", &format!("paused:{reason}{who}"));
        Instant::now() + Duration::from_secs(secs)
    }

    fn auto_off(&self, reason: &str) {
        let a = AutoOff { reason: reason.chars().take(300).collect(), at: now(), kernel: self.kernel.clone() };
        // when the data folder cannot be written the sensors still never start again in this process (kept in memory)
        if !policy::write_auto_off(&self.data_dir, &a) {
            if let Ok(mut g) = AUTO_OFF_MEM.lock() {
                g.insert(self.data_dir.clone(), a.clone());
            }
        }
        (self.hooks.notify)("ebpf_off", &format!("auto:{reason}"));
    }

    fn serve(&mut self, mut w: Worker, cfg: &WorkerCfg, dec: &Decision, handler: &mut Handler, stop: &AtomicBool) -> Outcome {
        let (tx, rx) = sync_channel::<Msg>(CHANNEL_FRAMES);
        let (ptx, prx) = sync_channel::<Msg>(PRIO_FRAMES);
        let rd = std::mem::replace(&mut w.rd, Box::new(std::io::empty()));
        let dropped = Arc::new(AtomicU64::new(0));
        let d2 = dropped.clone();
        let reader = std::thread::Builder::new().name("ebpf-read".into()).spawn(move || pump(rd, tx, ptx, d2));
        if reader.is_err() {
            (w.kill)();
            return Outcome::Fatal("thread".into());
        }
        let started = Instant::now();
        // kernel trouble from before this start is not ours to judge
        let _ = (self.hooks.trouble)();
        let rss0 = own_rss_kb();
        let mut agent_busy = Duration::ZERO;
        let mut ready: Option<Ready> = None;
        let mut last_frame = Instant::now();
        let mut last_tick = Instant::now();
        let mut last_policy = Instant::now();
        let mut win: VecDeque<Window> = VecDeque::new();
        let mut last_stats: Option<WStats> = None;
        let (mut parsed, mut bad) = (0u64, 0u64);
        let mut last_lost = 0u64;
        // 0.9.21 (`ebpf.run.lost`/`gaps`): events lost in all (kernel ring + agent queue) and how often a loss was noticed
        let mut gaps = 0u64;
        let mut ready_status: Option<serde_json::Value> = None;
        let out = loop {
            if stop.load(Ordering::Relaxed) {
                break Outcome::Stop;
            }
            let next = match prx.try_recv() {
                Ok(m) => Ok(m),
                Err(_) => rx.recv_timeout(Duration::from_millis(500)),
            };
            match next {
                Ok(Msg::Frame(t, p)) => {
                    last_frame = Instant::now();
                    match t {
                        T_READY => {
                            if let Ok(r) = serde_json::from_slice::<Ready>(&p) {
                                tyrosd_core::chain::set_enabled(true);
                                handler.set_self(r.self_tgid);
                                (self.hooks.notify)("ebpf_on", &format!("{}:{}", dec.sensors.join(","), if dec.live { "live" } else { "shadow" }));
                                ready_status = Some(serde_json::json!({
                                    "state": "running", "mode": if dec.live { "live" } else { "shadow" }, "sensors": dec.sensors,
                                    "attached": r.attached, "failed": r.failed, "selftest": r.selftest, "ring_kb": r.ring_kb,
                                    "obj_bytes": r.obj_bytes, "helper_pid": w.pid, "since": now(),
                                }));
                                ready = Some(r);
                            }
                        }
                        T_EVENTS => {
                            let t0 = Instant::now();
                            let (evs, rest) = parse_batch(&p);
                            parsed += evs.len() as u64;
                            if rest > 0 {
                                bad += 1;
                            }
                            for e in &evs {
                                handler.on_event(e);
                            }
                            agent_busy += t0.elapsed();
                        }
                        T_STATS => {
                            if let Ok(s) = serde_json::from_slice::<WStats>(&p) {
                                let ok: u64 = s.kernel.iter().map(|g| g[0]).sum();
                                let full: u64 = s.kernel.iter().map(|g| g[1]).sum();
                                win.push_back(Window {
                                    at: Instant::now(),
                                    ok,
                                    full,
                                    cpu_ms: s.cpu_ms,
                                    uptime_s: s.uptime_s,
                                    agent_ms: agent_busy.as_millis() as u64,
                                    dropped: dropped.load(Ordering::Relaxed),
                                });
                                while win.front().is_some_and(|x| x.at.elapsed() > Duration::from_secs(self.budget.window_s + 30)) {
                                    win.pop_front();
                                }
                                let full_now: u64 = s.kernel.iter().map(|g| g[1] + g[2]).sum::<u64>() + dropped.load(Ordering::Relaxed);
                                if full_now > last_lost {
                                    tyrosd_core::chain::note_gap(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0));
                                    last_lost = full_now;
                                    gaps += 1;
                                }
                                let rss = s.rss_kb;
                                last_stats = Some(s);
                                let grown = own_rss_kb().saturating_sub(rss0);
                                if let Some(r) = check_budget(&self.budget, &win, rss, grown) {
                                    break Outcome::Budget(r);
                                }
                            }
                        }
                        T_FATAL => {
                            let f: Fatal = serde_json::from_slice(&p).unwrap_or_default();
                            break Outcome::Fatal(format!("{}:{}", f.reason, f.detail.chars().take(160).collect::<String>()));
                        }
                        _ => {}
                    }
                }
                Ok(Msg::End) | Err(RecvTimeoutError::Disconnected) => break Outcome::Exited,
                Err(RecvTimeoutError::Timeout) => {}
            }
            if last_frame.elapsed() > Duration::from_secs(self.budget.silence_s) && started.elapsed() > Duration::from_secs(self.budget.silence_s) {
                break Outcome::Silent;
            }
            if last_tick.elapsed() >= Duration::from_secs(1) {
                last_tick = Instant::now();
                let t0 = Instant::now();
                handler.tick();
                agent_busy += t0.elapsed();
                if let Some(why) = (self.hooks.trouble)() {
                    // a kernel that reports a bug, a lockup or a bad page after the programs were loaded (review N3)
                    break Outcome::Trouble(why);
                }
                if let Some(rs) = &ready_status {
                    let mut v = rs.clone();
                    if let Some(s) = &last_stats {
                        v["kernel_counters"] = counters_json(s);
                        v["helper"] = serde_json::json!({"rss_kb": s.rss_kb, "cpu_ms": s.cpu_ms, "uptime_s": s.uptime_s, "forwarded": s.forwarded, "bytes": s.bytes});
                        v["exits_counted"] = s.exits.into();
                    }
                    let c = tyrosd_core::kernelsrc::counters();
                    v["exec_compare"] = serde_json::json!({"both": c[0], "new_only": c[1], "old_only": c[2], "argv_gain": c[3], "used": c[4], "late": c[5]});
                    v["events"] = handler.counts_json();
                    v["parsed"] = parsed.into();
                    // 0.9.21 (inventory `ebpf.run`): the totals the attack map shows (`events` above is the per-kind table)
                    v["events_n"] = parsed.into();
                    v["lost"] = last_lost.into();
                    v["gaps"] = gaps.into();
                    v["bad_batches"] = bad.into();
                    v["restarts"] = RESTARTS.load(Ordering::Relaxed).into();
                    v["budget_pauses"] = BUDGET_PAUSES.load(Ordering::Relaxed).into();
                    v["agent"] = serde_json::json!({"busy_ms": agent_busy.as_millis() as u64, "dropped_events": dropped.load(Ordering::Relaxed), "rss_growth_kb": own_rss_kb().saturating_sub(rss0)});
                    v["flows"] = serde_json::json!({"distinct": handler.flow_count(), "top": handler.flows_top(10)});
                    v["trial_hits"] = serde_json::json!(handler.hits.iter().rev().take(10).collect::<Vec<_>>());
                    set_status(v);
                }
            }
            if last_policy.elapsed() >= Duration::from_secs(5) {
                last_policy = Instant::now();
                let d = (self.decide)();
                if !d.run || d.sensors != dec.sensors || d.live != dec.live {
                    break Outcome::PolicyChanged;
                }
            }
        };
        // every way out: the chain correlation off, the helper ended (the kernel then removes the programs)
        tyrosd_core::chain::set_enabled(false);
        let _ = &ready;
        let _ = cfg;
        break_with(&mut w, "end");
        out
    }
}

static AUTO_OFF_MEM: Mutex<std::collections::BTreeMap<String, AutoOff>> = Mutex::new(std::collections::BTreeMap::new());

pub static RESTARTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// pauses because of a budget breach (since the agent started)
pub static BUDGET_PAUSES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn break_with(w: &mut Worker, _why: &str) {
    (w.kill)();
}

fn sleep_stop(stop: &AtomicBool, secs: u64) {
    for _ in 0..secs * 4 {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn counters_json(s: &WStats) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    for (i, g) in GROUPS.iter().enumerate() {
        m.insert((*g).into(), serde_json::json!({"ok": s.kernel[i][0], "ring_full": s.kernel[i][1], "rate_limited": s.kernel[i][2], "filtered": s.kernel[i][3]}));
    }
    serde_json::Value::Object(m)
}

/// Kernel taint bits that mean "the kernel itself had a problem": machine check (4), bad page (5), oops or BUG (7), soft
/// lockup (14). Not the warning bit (9): `WARN()` also fires for harmless driver cases and for things a user can reach.
const TAINT_TROUBLE: u64 = (1 << 4) | (1 << 5) | (1 << 7) | (1 << 14);

/// Watches `/proc/sys/kernel/tainted` instead of the kernel log (review M1/M2): the log is closed to the agent's unit
/// (`ProtectKernelLogs=yes`) and its lines contain process names a local user chooses (a program called `BUG: ` made a
/// text search trigger). The taint flags are set by the kernel itself, cannot be written by users, and readable under
/// the unit. A call returns the reason when a trouble bit appeared since the previous call; bits that were already set
/// at the first call do not count.
pub fn taint_watch() -> Box<dyn FnMut() -> Option<String> + Send> {
    taint_watch_at("/proc/sys/kernel/tainted".into())
}

pub fn taint_watch_at(path: String) -> Box<dyn FnMut() -> Option<String> + Send> {
    let read = move || -> Option<u64> { std::fs::read_to_string(&path).ok()?.trim().parse::<u64>().ok() };
    let mut prev = read();
    Box::new(move || {
        let now = read()?;
        let before = prev.unwrap_or(now);
        prev = Some(now);
        let new = now & !before & TAINT_TROUBLE;
        if new == 0 {
            return None;
        }
        let names: Vec<&str> = [(4, "machine_check"), (5, "bad_page"), (7, "oops_or_bug"), (14, "soft_lockup")].iter().filter(|(b, _)| new & (1 << b) != 0).map(|(_, n)| *n).collect();
        Some(format!("taint:{now:#x}:{}", names.join(",")))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// A fake helper: a thread that writes the given frames into a pipe
    struct Fake {
        script: Vec<Vec<(u8, Vec<u8>)>>,
        started: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        keep_open_ms: u64,
    }
    impl Spawner for Fake {
        fn spawn(&mut self, _cfg: &WorkerCfg) -> std::io::Result<Worker> {
            let n = self.started.fetch_add(1, Ordering::SeqCst);
            let frames = self.script.get(n).or(self.script.last()).cloned().unwrap_or_default();
            let (r, mut wr) = std::io::pipe()?;
            let keep = self.keep_open_ms;
            std::thread::spawn(move || {
                for (t, p) in frames {
                    if write_frame(&mut wr, t, &p).is_err() {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                std::thread::sleep(Duration::from_millis(keep));
                let _ = wr.flush();
            });
            Ok(Worker { rd: Box::new(r), pid: 1, kill: Box::new(|| {}) })
        }
    }

    fn ready() -> (u8, Vec<u8>) {
        (T_READY, serde_json::to_vec(&Ready { attached: vec!["ty_exec".into()], selftest: "ok".into(), ..Default::default() }).unwrap())
    }
    fn fatal(r: &str) -> (u8, Vec<u8>) {
        (T_FATAL, serde_json::to_vec(&Fatal { reason: r.into(), detail: "x".into() }).unwrap())
    }
    fn dec_on() -> Decision {
        Decision { run: true, sensors: vec!["exec".into()], live: false, why_not: String::new() }
    }

    fn sup(dir: &str, f: Fake, d: Decision, budget: Budget) -> (Supervisor, std::sync::Arc<Mutex<Vec<String>>>) {
        let log = std::sync::Arc::new(Mutex::new(Vec::new()));
        let l2 = log.clone();
        (
            Supervisor {
                data_dir: dir.into(),
                budget,
                spawner: Box::new(f),
                decide: Box::new(move || d.clone()),
                hooks: Hooks { snapshot: None, notify: Box::new(move |k, d| l2.lock().unwrap().push(format!("{k}:{d}"))), trouble: Box::new(|| None) },
                kernel: "6.8-test".into(),
                tune: None,
            },
            log,
        )
    }

    fn run_for(s: Supervisor, ms: u64) {
        let _g = crate::CHAIN_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let st = stop.clone();
        let h = std::thread::spawn(move || s.run(&st));
        std::thread::sleep(Duration::from_millis(ms));
        stop.store(true, Ordering::Relaxed);
        h.join().unwrap();
    }

    #[test]
    fn verifier_rejection_switches_off_for_good_and_notifies() {
        let d = tempfile::tempdir().unwrap();
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (s, log) = sup(d.path().to_str().unwrap(), Fake { script: vec![vec![fatal("load_rejected")]], started: n.clone(), keep_open_ms: 0 }, dec_on(), Budget::default());
        run_for(s, 1500);
        assert_eq!(n.load(Ordering::SeqCst), 1, "no second attempt after a rejection");
        let a = policy::read_auto_off(d.path().to_str().unwrap()).expect("auto-off file");
        assert!(a.reason.starts_with("load_rejected") && a.kernel == "6.8-test");
        assert!(log.lock().unwrap().iter().any(|x| x.starts_with("ebpf_off:auto:load_rejected")));
    }

    #[test]
    fn running_helper_events_reach_the_handler_and_status() {
        let d = tempfile::tempdir().unwrap();
        let mut batch = crate::events::testenc::exec(777, 1, "sh", "/bin/sh", &["sh", "-c", "id"]);
        batch.extend(crate::events::testenc::exec(778, 1, "x", "/tmp/evil", &["evil"]));
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (s, log) = sup(d.path().to_str().unwrap(), Fake { script: vec![vec![ready(), (T_EVENTS, batch)]], started: n, keep_open_ms: 3000 }, dec_on(), Budget::default());
        run_for(s, 2500);
        assert!(log.lock().unwrap().iter().any(|x| x.starts_with("ebpf_on:exec:shadow")));
        // status is written at the second tick; the last value is "agent_stopping" after the stop, so check the log file
        let shadow = std::fs::read_to_string(d.path().join("ebpf-shadow.jsonl")).unwrap();
        assert!(shadow.contains("exec_from_temp"));
        assert!(policy::read_auto_off(d.path().to_str().unwrap()).is_none());
    }

    #[test]
    fn helper_that_keeps_dying_pauses_after_three_restarts_and_is_not_off_for_good() {
        let d = tempfile::tempdir().unwrap();
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // no frames at all: the pipe closes at once = the helper exited
        let (mut s, log) = sup(d.path().to_str().unwrap(), Fake { script: vec![vec![]], started: n.clone(), keep_open_ms: 0 }, dec_on(), Budget { restarts_per_hour: 1, pause_base_s: 1, pause_max_s: 2, ..Budget::default() });
        s.budget.silence_s = 5;
        run_for(s, 22_000);
        // F3: before, the fourth restart in an hour was the end (helper_unstable for good); now a pause, then again
        assert!(n.load(Ordering::SeqCst) >= 5, "the helper is started again after the pause, started {}", n.load(Ordering::SeqCst));
        assert!(policy::read_auto_off(d.path().to_str().unwrap()).is_none(), "no permanent switch-off for an unstable helper");
        assert!(log.lock().unwrap().iter().filter(|x| x.contains("paused:helper_unstable")).count() >= 2, "{:?}", log.lock().unwrap());
    }

    #[test]
    fn silent_helper_is_killed_and_counted() {
        let d = tempfile::tempdir().unwrap();
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (mut s, log) = sup(d.path().to_str().unwrap(), Fake { script: vec![vec![ready()]], started: n.clone(), keep_open_ms: 60_000 }, dec_on(), Budget { silence_s: 2, restarts_per_hour: 0, ..Budget::default() });
        s.budget.silence_s = 2;
        run_for(s, 4500);
        assert!(policy::read_auto_off(d.path().to_str().unwrap()).is_none());
        assert!(log.lock().unwrap().iter().any(|x| x.contains("paused:helper_unstable")), "{:?}", log.lock().unwrap());
    }

    #[test]
    fn policy_off_never_starts_the_helper() {
        let d = tempfile::tempdir().unwrap();
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let off = Decision { why_not: "local_off".into(), ..Default::default() };
        let (s, _log) = sup(d.path().to_str().unwrap(), Fake { script: vec![vec![ready()]], started: n.clone(), keep_open_ms: 0 }, off, Budget::default());
        run_for(s, 1200);
        assert_eq!(n.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn budget_loss_cpu_and_memory() {
        let b = Budget { window_s: 60, ..Budget::default() };
        let t0 = Instant::now() - Duration::from_secs(120);
        let mk = |secs: u64, ok: u64, full: u64, cpu: u64, up: u64| Window { at: t0 + Duration::from_secs(secs), ok, full, cpu_ms: cpu, uptime_s: up, agent_ms: 0, dropped: 0 };
        // too short a window: no judgement
        let mut w: VecDeque<Window> = VecDeque::new();
        w.push_back(mk(0, 0, 0, 0, 0));
        w.push_back(mk(30, 1000, 500, 10, 30));
        assert!(check_budget(&b, &w, 1000, 0).is_none());
        // loss over a full window
        w.push_back(mk(70, 2000, 600, 20, 70));
        let r = check_budget(&b, &w, 1000, 0).unwrap();
        assert!(r.starts_with("loss:"), "{r}");
        // cpu: 2000 ms of CPU in 70 s = 2.9 %
        let mut w2: VecDeque<Window> = VecDeque::new();
        w2.push_back(mk(0, 0, 0, 0, 0));
        w2.push_back(mk(70, 5000, 0, 2000, 70));
        assert!(check_budget(&b, &w2, 1000, 0).unwrap().starts_with("cpu:"));
        // quiet and cheap
        let mut w3: VecDeque<Window> = VecDeque::new();
        w3.push_back(mk(0, 0, 0, 0, 0));
        w3.push_back(mk(70, 5000, 0, 100, 70));
        assert!(check_budget(&b, &w3, 1000, 0).is_none());
        // memory counts at once
        assert!(check_budget(&b, &w3, 70_000, 0).unwrap().starts_with("memory:"));
    }


    fn stats(cpu_ms: u64, uptime_s: u64) -> (u8, Vec<u8>) {
        (T_STATS, serde_json::to_vec(&WStats { cpu_ms, uptime_s, ..Default::default() }).unwrap())
    }

    /// M3: a budget breach (load that a local user can make) pauses and tries again - it never writes the permanent
    /// switch-off (that is what the first version did)
    #[test]
    fn budget_breach_pauses_and_resumes_but_never_switches_off_for_good() {
        let d = tempfile::tempdir().unwrap();
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let script = vec![ready(), stats(0, 0), stats(90_000, 1)];
        let (s, log) = sup(
            d.path().to_str().unwrap(),
            Fake { script: vec![script], started: n.clone(), keep_open_ms: 3000 },
            dec_on(),
            Budget { window_s: 0, pause_base_s: 1, pause_max_s: 1, ..Budget::default() },
        );
        run_for(s, 7000);
        assert!(n.load(Ordering::SeqCst) >= 2, "the sensors must start again after the pause, started {}", n.load(Ordering::SeqCst));
        assert!(policy::read_auto_off(d.path().to_str().unwrap()).is_none(), "no permanent switch-off for load");
        assert!(log.lock().unwrap().iter().any(|x| x.starts_with("ebpf_off:paused:cpu")), "{:?}", log.lock().unwrap());
    }

    #[test]
    fn pause_grows_and_is_capped() {
        let b = Budget::default();
        assert_eq!((pause_secs(&b, 0), pause_secs(&b, 1), pause_secs(&b, 2)), (600, 1800, 5400));
        assert_eq!(pause_secs(&b, 5), 6 * 3600);
        assert_eq!(pause_secs(&b, u32::MAX), 6 * 3600);
    }

    /// L2: one failed start (process limit, no memory) is a restart like a died helper, not the end
    struct Flaky {
        inner: Fake,
        failed: bool,
    }
    impl Spawner for Flaky {
        fn spawn(&mut self, cfg: &WorkerCfg) -> std::io::Result<Worker> {
            if !self.failed {
                self.failed = true;
                return Err(std::io::Error::other("EAGAIN: Resource temporarily unavailable"));
            }
            self.inner.spawn(cfg)
        }
    }

    #[test]
    fn a_single_spawn_failure_is_not_permanent() {
        let d = tempfile::tempdir().unwrap();
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (mut s, log) = sup(d.path().to_str().unwrap(), Fake { script: vec![vec![ready()]], started: n.clone(), keep_open_ms: 4000 }, dec_on(), Budget::default());
        let inner = Fake { script: vec![vec![ready()]], started: n.clone(), keep_open_ms: 4000 };
        s.spawner = Box::new(Flaky { inner, failed: false });
        run_for(s, 8500);
        assert_eq!(n.load(Ordering::SeqCst), 1, "the second try started");
        assert!(policy::read_auto_off(d.path().to_str().unwrap()).is_none());
        assert!(log.lock().unwrap().iter().any(|x| x.starts_with("ebpf_on:")));
    }

    #[test]
    fn agent_side_budget_cpu_memory_and_dropped_events() {
        let b = Budget { window_s: 60, ..Budget::default() };
        let t0 = Instant::now() - Duration::from_secs(120);
        let mk = |secs: u64, ok: u64, agent_ms: u64, dropped: u64| Window { at: t0 + Duration::from_secs(secs), ok, full: 0, cpu_ms: 0, uptime_s: secs, agent_ms, dropped };
        // 3000 ms of event handling in 70 s = 4.3 % of a core
        let w: VecDeque<Window> = VecDeque::from(vec![mk(0, 0, 0, 0), mk(70, 5000, 3000, 0)]);
        assert!(check_budget(&b, &w, 1000, 0).unwrap().starts_with("agent_cpu:"));
        let w: VecDeque<Window> = VecDeque::from(vec![mk(0, 0, 0, 0), mk(70, 5000, 300, 0)]);
        assert!(check_budget(&b, &w, 1000, 0).is_none());
        assert!(check_budget(&b, &w, 1000, 70_000).unwrap().starts_with("agent_memory:"));
        // events the agent had to drop count as loss
        let w: VecDeque<Window> = VecDeque::from(vec![mk(0, 0, 0, 0), mk(70, 5000, 300, 800)]);
        assert!(check_budget(&b, &w, 1000, 0).unwrap().starts_with("loss:"));
    }

    /// M4: a handler that is behind makes the reader drop event frames (counted); control frames still get through
    #[test]
    fn event_frames_are_dropped_and_counted_when_the_queue_is_full() {
        let mut buf = Vec::new();
        let mut batch = crate::events::testenc::exec(1, 1, "a", "/bin/a", &["a"]);
        batch.extend(crate::events::testenc::exec(2, 1, "b", "/bin/b", &["b"]));
        batch.extend(crate::events::testenc::exec(3, 1, "c", "/bin/c", &["c"]));
        for _ in 0..600 {
            write_frame(&mut buf, T_EVENTS, &batch).unwrap();
        }
        write_frame(&mut buf, T_STATS, &serde_json::to_vec(&WStats::default()).unwrap()).unwrap();
        let (tx, rx) = sync_channel::<Msg>(4);
        let (ptx, _prx) = sync_channel::<Msg>(PRIO_FRAMES);
        let dropped = Arc::new(AtomicU64::new(0));
        let d2 = dropped.clone();
        let h = std::thread::spawn(move || pump(Box::new(std::io::Cursor::new(buf)), tx, ptx, d2));
        std::thread::sleep(Duration::from_millis(300)); // nobody takes frames: the queue stays full
        let (mut events, mut other) = (0, 0);
        while let Ok(m) = rx.recv_timeout(Duration::from_secs(2)) {
            match m {
                Msg::Frame(T_EVENTS, _) => events += 1,
                Msg::Frame(..) => other += 1,
                Msg::End => break,
            }
        }
        h.join().unwrap();
        assert_eq!((events, other), (4, 1), "4 queued event frames, the statistics frame was not dropped");
        assert_eq!(dropped.load(Ordering::Relaxed), 3 * 596, "every dropped event is counted");
    }

    /// N4: a full queue drops program starts but not the integrity events that came in the same frames
    #[test]
    fn integrity_events_survive_a_full_queue() {
        use crate::events::testenc::*;
        let mut buf = Vec::new();
        let mut batch = exec(1, 1, "a", "/bin/a", &["a"]);
        batch.extend(sys(crate::events::EV_BPF, 77, "evil", 5, ""));
        batch.extend(exec(3, 1, "c", "/bin/c", &["c"]));
        batch.extend(sys(crate::events::EV_MODULE, 78, "evilmod", 1, ""));
        for _ in 0..100 {
            write_frame(&mut buf, T_EVENTS, &batch).unwrap();
        }
        let (tx, rx) = sync_channel::<Msg>(2);
        let (ptx, prx) = sync_channel::<Msg>(PRIO_FRAMES);
        let dropped = Arc::new(AtomicU64::new(0));
        let d2 = dropped.clone();
        let h = std::thread::spawn(move || pump(Box::new(std::io::Cursor::new(buf)), tx, ptx, d2));
        std::thread::sleep(Duration::from_millis(300));
        h.join().unwrap();
        let mut prio_events = 0;
        while let Ok(Msg::Frame(_, p)) = prx.try_recv() {
            let (evs, rest) = parse_batch(&p);
            assert_eq!(rest, 0);
            assert!(evs.iter().all(|e| matches!(e.kind, crate::events::Kind::Bpf { .. } | crate::events::Kind::Module { .. })));
            prio_events += evs.len();
        }
        drop(rx);
        // 98 frames did not fit into the main queue: 2 integrity events each (64 frames fit into the second lane)
        assert_eq!(prio_events, 64 * 2);
        // what could not be kept is counted: all 4 events of the 34 frames beyond the second lane, the two program starts of the others
        assert_eq!(dropped.load(Ordering::Relaxed), 34 * 4 + 64 * 2);
    }

    /// M1/M2: the watch reads the taint flags of the kernel, not log text
    #[test]
    fn taint_watch_sees_new_kernel_trouble_only() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("tainted");
        let path = p.to_str().unwrap().to_string();
        std::fs::write(&p, "128\n").unwrap(); // an oops long before the sensors started
        let mut w = taint_watch_at(path.clone());
        assert!(w().is_none(), "bits that were set before do not count");
        std::fs::write(&p, "640\n").unwrap(); // + warning (bit 9): harmless
        assert!(w().is_none());
        std::fs::write(&p, format!("{}\n", 640 | (1 << 14))).unwrap(); // + soft lockup
        let r = w().expect("new trouble bit");
        assert!(r.contains("soft_lockup"), "{r}");
        assert!(w().is_none(), "reported once");
        // unreadable: no verdict
        let mut gone = taint_watch_at(d.path().join("none").to_str().unwrap().into());
        assert!(gone().is_none());
    }

    /// M2: what a process is called does not matter any more - there is no text search in anything a user controls
    #[test]
    fn process_names_that_look_like_kernel_messages_change_nothing() {
        let d = tempfile::tempdir().unwrap();
        let mut batch = crate::events::testenc::exec(777, 1, "BUG: soft lockup", "/tmp/x", &["Oops: kernel panic"]);
        batch.extend(crate::events::testenc::exec(778, 1, "Oops: ", "/tmp/y", &["BUG: "]));
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (s, log) = sup(d.path().to_str().unwrap(), Fake { script: vec![vec![ready(), (T_EVENTS, batch)]], started: n, keep_open_ms: 3000 }, dec_on(), Budget::default());
        run_for(s, 2500);
        assert!(policy::read_auto_off(d.path().to_str().unwrap()).is_none());
        assert!(!log.lock().unwrap().iter().any(|x| x.contains("auto:") || x.contains("paused")), "{:?}", log.lock().unwrap());
    }

    /// N3: one report of kernel trouble pauses (foreign driver, overbooked VM); a second serious one is the end on this kernel
    #[test]
    fn kernel_trouble_pauses_once_and_switches_off_for_good_the_second_time() {
        let d = tempfile::tempdir().unwrap();
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (mut s, log) = sup(d.path().to_str().unwrap(), Fake { script: vec![vec![ready()]], started: n.clone(), keep_open_ms: 6000 }, dec_on(), Budget { pause_base_s: 1, pause_max_s: 1, ..Budget::default() });
        let mut calls = 0;
        s.hooks.trouble = Box::new(move || {
            calls += 1;
            (calls == 3 || calls == 6).then(|| "taint:0x80:oops_or_bug".to_string())
        });
        run_for(s, 9000);
        assert!(log.lock().unwrap().iter().any(|x| x.starts_with("ebpf_off:paused:kernel_trouble")), "{:?}", log.lock().unwrap());
        let a = policy::read_auto_off(d.path().to_str().unwrap()).expect("auto-off after the second");
        assert!(a.reason.starts_with("kernel_trouble:"), "{}", a.reason);
        assert_eq!(n.load(Ordering::SeqCst), 2, "started again after the first pause only");
        assert!(!tyrosd_core::chain::enabled(), "L1: the chain correlation is off after every way out");
    }

    #[test]
    fn a_soft_lockup_only_ever_pauses() {
        let d = tempfile::tempdir().unwrap();
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (mut s, log) = sup(d.path().to_str().unwrap(), Fake { script: vec![vec![ready()]], started: n.clone(), keep_open_ms: 6000 }, dec_on(), Budget { pause_base_s: 1, pause_max_s: 1, ..Budget::default() });
        let mut calls = 0;
        s.hooks.trouble = Box::new(move || {
            calls += 1;
            (calls % 3 == 0).then(|| "taint:0x4000:soft_lockup".to_string())
        });
        run_for(s, 9000);
        assert!(policy::read_auto_off(d.path().to_str().unwrap()).is_none());
        assert!(n.load(Ordering::SeqCst) >= 3, "{}", n.load(Ordering::SeqCst));
        assert!(log.lock().unwrap().iter().filter(|x| x.contains("paused:kernel_trouble")).count() >= 2);
    }

    /// F3: the pause names who started the programs (shadow log and status)
    #[test]
    fn a_pause_names_the_user_that_started_the_flood() {
        let d = tempfile::tempdir().unwrap();
        let mut batch = Vec::new();
        for i in 0..50u32 {
            let mut e = crate::events::testenc::exec_p(6000 + i, 1, "flood", "bash", "/usr/bin/true", &["true"]);
            e[24..28].copy_from_slice(&4242u32.to_ne_bytes());
            batch.extend(e);
        }
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let script = vec![ready(), (T_EVENTS, batch), stats(0, 0), stats(90_000, 1)];
        let (s, log) = sup(d.path().to_str().unwrap(), Fake { script: vec![script], started: n, keep_open_ms: 3000 }, dec_on(), Budget { window_s: 0, pause_base_s: 1, pause_max_s: 1, ..Budget::default() });
        run_for(s, 3500);
        assert!(log.lock().unwrap().iter().any(|x| x.starts_with("ebpf_off:paused:cpu") && x.contains("top_uid=4242:50")), "{:?}", log.lock().unwrap());
        let shadow = std::fs::read_to_string(d.path().join("ebpf-shadow.jsonl")).unwrap();
        assert!(shadow.contains("sensor_pause") && shadow.contains("uid=4242 comm=flood parent=bash execs=50"), "{shadow}");
    }
}
