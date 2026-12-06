//! Sensor supervisor and progress watchdog (0.9.12).
//!
//! Before 0.9.12 a sensor thread (proc connector, fanotify, decoy and credential watch) ended for good on the first
//! read error and only wrote a log line – the server stayed without that sensor until the next restart of the agent.
//! [`supervise`] runs a sensor again after an error, with a growing pause (1 s, 2 s, 4 s … at most 60 s; back to 1 s
//! after it ran for 5 minutes) and counts the restarts ([`RESTARTS`], sent with the heartbeat).
//!
//! Progress watchdog: sensors that wait with a time limit call [`Beat::tick`] at least once a second, even when idle.
//! A sensor that is running but has not ticked for [`STALL_S`] seconds hangs somewhere (blocked in a callback, the
//! kernel, a lock). It is reported as stalled ([`stalled`], heartbeat field) – never killed: a forced restart of a
//! thread that holds kernel state could do more harm than the report.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Sensor restarts after an error since the start
pub static RESTARTS: AtomicU64 = AtomicU64::new(0);
/// No tick for this long while running → stalled
pub const STALL_S: u64 = 300;
/// Longest pause between two restarts
pub const BACKOFF_MAX: Duration = Duration::from_secs(60);
/// A run of at least this length resets the pause to 1 s
pub const STABLE: Duration = Duration::from_secs(300);

/// Why a sensor run ended
#[derive(Debug, Clone, PartialEq)]
pub enum Exit {
    /// could not be set up (missing kernel feature, no permission) – on the first attempt the sensor is given up,
    /// as before (the caller logs the fallback)
    Unavailable(String),
    /// ran and then failed (read error, socket closed …) – restarted
    Failed(String),
}

impl std::fmt::Display for Exit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Exit::Unavailable(e) | Exit::Failed(e) => f.write_str(e),
        }
    }
}

/// Liveness of one sensor
pub struct Beat {
    pub name: &'static str,
    /// Unix seconds of the last tick
    last: AtomicU64,
    /// the sensor run is active (between start and end of a run)
    running: AtomicBool,
    /// the sensor ticks on its own while idle – only then can a missing tick mean "stalled"
    ticks: bool,
    /// stall already logged
    reported: AtomicBool,
}

impl Beat {
    pub fn new(name: &'static str, ticks: bool) -> Beat {
        Beat { name, last: AtomicU64::new(now_s()), running: AtomicBool::new(false), ticks, reported: AtomicBool::new(false) }
    }

    /// The sensor made progress (or waited idle within its time limit)
    pub fn tick(&self) {
        self.last.store(now_s(), Ordering::Relaxed);
    }

    /// Stalled at `now`: running, ticking sensor without tick for more than `STALL_S`
    pub fn stalled_at(&self, now: u64) -> bool {
        self.ticks && self.running.load(Ordering::Relaxed) && now.saturating_sub(self.last.load(Ordering::Relaxed)) > STALL_S
    }

    #[cfg(test)]
    fn set_last(&self, t: u64) {
        self.last.store(t, Ordering::Relaxed);
    }
}

static SENSORS: Mutex<Vec<Arc<Beat>>> = Mutex::new(Vec::new());

/// Register a sensor for the watchdog (the same name twice: the existing entry is returned)
pub fn register(name: &'static str, ticks: bool) -> Arc<Beat> {
    let mut s = SENSORS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(b) = s.iter().find(|b| b.name == name) {
        return b.clone();
    }
    let b = Arc::new(Beat::new(name, ticks));
    s.push(b.clone());
    b
}

/// Names of the sensors that are stalled right now. A change is logged once (stalled / running again).
pub fn stalled() -> Vec<&'static str> {
    let now = now_s();
    let s = SENSORS.lock().unwrap_or_else(|e| e.into_inner());
    let mut out = Vec::new();
    for b in s.iter() {
        let st = b.stalled_at(now);
        if st != b.reported.swap(st, Ordering::Relaxed) {
            if st {
                crate::elog!("[tyrosecd] sensor {} stalled: no progress for {} s (reported to the central server, not restarted)", b.name, now.saturating_sub(b.last.load(Ordering::Relaxed)));
            } else {
                crate::elog!("[tyrosecd] sensor {} is making progress again", b.name);
            }
        }
        if st {
            out.push(b.name);
        }
    }
    out
}

/// Pause before the next restart: doubles from 1 s up to `BACKOFF_MAX`; a long, stable run starts over at 1 s
#[derive(Debug)]
pub struct Backoff(Duration);

impl Default for Backoff {
    fn default() -> Self {
        Backoff(Duration::from_secs(1))
    }
}

impl Backoff {
    /// pause after a run of length `ran`
    pub fn next(&mut self, ran: Duration) -> Duration {
        if ran >= STABLE {
            self.0 = Duration::from_secs(1);
        }
        let d = self.0;
        self.0 = (self.0 * 2).min(BACKOFF_MAX);
        d
    }
}

/// Run the sensor `run` until `stop`; restart it after an error with backoff. `Exit::Unavailable` on the very first
/// attempt gives up (returns the reason), as before 0.9.12. Returns `None` when stopped.
pub fn supervise(beat: &Beat, stop: &AtomicBool, mut run: impl FnMut(&Beat) -> Result<(), Exit>) -> Option<Exit> {
    supervise_with(beat, stop, &mut run, |d| sleep_unless(stop, d))
}

fn supervise_with(beat: &Beat, stop: &AtomicBool, run: &mut dyn FnMut(&Beat) -> Result<(), Exit>, sleep: impl Fn(Duration)) -> Option<Exit> {
    let mut backoff = Backoff::default();
    let mut first = true;
    let mut own = 0u64;
    loop {
        beat.tick();
        beat.running.store(true, Ordering::Relaxed);
        let t = Instant::now();
        let r = run(beat);
        beat.running.store(false, Ordering::Relaxed);
        if stop.load(Ordering::Relaxed) {
            return None;
        }
        let why = match r {
            Err(e @ Exit::Unavailable(_)) if first => return Some(e),
            Err(e) => e.to_string(),
            Ok(()) => "ended unexpectedly".into(),
        };
        first = false;
        let n = RESTARTS.fetch_add(1, Ordering::Relaxed) + 1;
        own += 1;
        let pause = backoff.next(t.elapsed());
        // a sensor that fails for good restarts once a minute – log the first ones, then less and less often
        if own <= 5 || own.is_power_of_two() {
            crate::elog!("[tyrosecd] sensor {} ended ({why}) – restarting in {} s ({own} restarts of this sensor, {n} in total)", beat.name, pause.as_secs());
        }
        sleep(pause);
        if stop.load(Ordering::Relaxed) {
            return None;
        }
    }
}

fn sleep_unless(stop: &AtomicBool, d: Duration) {
    let end = Instant::now() + d;
    while Instant::now() < end && !stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(200).min(end.saturating_duration_since(Instant::now())));
    }
}

fn now_s() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn backoff_grows_to_a_minute_and_resets_after_a_stable_run() {
        let mut b = Backoff::default();
        let short = Duration::from_secs(1);
        let seq: Vec<u64> = (0..9).map(|_| b.next(short).as_secs()).collect();
        assert_eq!(seq, vec![1, 2, 4, 8, 16, 32, 60, 60, 60]);
        assert_eq!(b.next(STABLE).as_secs(), 1, "stable run → start over");
        assert_eq!(b.next(short).as_secs(), 2);
    }

    #[test]
    fn failed_sensor_is_restarted_with_backoff_until_stop() {
        let stop = AtomicBool::new(false);
        let beat = Beat::new("test-restart", true);
        let before = RESTARTS.load(Ordering::Relaxed);
        let runs = RefCell::new(0u32);
        let pauses = RefCell::new(Vec::new());
        let mut run = |_: &Beat| {
            *runs.borrow_mut() += 1;
            if *runs.borrow() == 4 {
                stop.store(true, Ordering::Relaxed); // fourth run ends because the agent stops
                return Ok(());
            }
            Err(Exit::Failed("read error".into()))
        };
        let r = supervise_with(&beat, &stop, &mut run, |d| pauses.borrow_mut().push(d.as_secs()));
        assert_eq!(r, None, "stopped, no give-up");
        assert_eq!(*runs.borrow(), 4, "restarted after each error");
        assert_eq!(*pauses.borrow(), vec![1, 2, 4]);
        assert!(RESTARTS.load(Ordering::Relaxed) >= before + 3, "restarts counted");
    }

    #[test]
    fn unavailable_on_first_attempt_gives_up_but_later_it_is_retried() {
        let stop = AtomicBool::new(false);
        let beat = Beat::new("test-unavail", true);
        let mut run = |_: &Beat| Err(Exit::Unavailable("no permission".into()));
        assert_eq!(supervise_with(&beat, &stop, &mut run, |_| {}), Some(Exit::Unavailable("no permission".into())));
        // worked once, then unavailable: keep trying (e.g. a socket error after a while)
        let n = RefCell::new(0);
        let mut run = |_: &Beat| {
            *n.borrow_mut() += 1;
            match *n.borrow() {
                1 => Err(Exit::Failed("closed".into())),
                2 => Err(Exit::Unavailable("busy".into())),
                _ => {
                    stop.store(true, Ordering::Relaxed);
                    Ok(())
                }
            }
        };
        assert_eq!(supervise_with(&beat, &stop, &mut run, |_| {}), None);
        assert_eq!(*n.borrow(), 3);
    }

    #[test]
    fn watchdog_reports_only_running_ticking_sensors_without_progress() {
        let b = Beat::new("test-stall", true);
        let now = now_s();
        b.running.store(true, Ordering::Relaxed);
        b.set_last(now - 10);
        assert!(!b.stalled_at(now), "recent tick");
        b.set_last(now - STALL_S - 5);
        assert!(b.stalled_at(now), "no tick for more than 5 min");
        b.running.store(false, Ordering::Relaxed);
        assert!(!b.stalled_at(now), "not running (between restarts / given up)");
        let blocking = Beat::new("test-blocking", false);
        blocking.running.store(true, Ordering::Relaxed);
        blocking.set_last(now - 3600);
        assert!(!blocking.stalled_at(now), "sensors that block without time limit are never 'stalled'");
        // registry + report
        let r = register("test-registry", true);
        r.running.store(true, Ordering::Relaxed);
        r.set_last(now - STALL_S - 60);
        assert!(stalled().contains(&"test-registry"));
        r.tick();
        assert!(!stalled().contains(&"test-registry"));
        assert!(Arc::ptr_eq(&r, &register("test-registry", true)), "same name → same entry");
    }
}
