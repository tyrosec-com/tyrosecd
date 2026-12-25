//! Budgets and the kill switch of the TLS helper (stage T1).
//!
//! Rule "stable, light, only better": the helper stays below 1 % of a core and 32 MB on average. A load that is too high
//! is answered in steps, from the mildest: (1) the kernel side passes on fewer calls (throttle level, each halves the rate),
//! (2) the helper drops what it holds (memory or CPU: every connection is then a counted gap), (3) only a runaway that no
//! traffic can explain (cost budgets keep what outsiders can make it spend far below that) ends the helper - the kernel
//! unloads every uprobe when the helper's file descriptors close. The parent restarts it with a growing pause, never for
//! good: a visitor or a local user must not be able to switch the sensor off for good by sending traffic (review M8).

use serde::{Deserialize, Serialize};

pub const CPU_TRIP_PCT: f64 = 2.0;
pub const RSS_TRIP_KB: u64 = 64 * 1024;
/// events per second that the helper is meant to handle (the kernel side passes on 12 000 calls per second in all)
pub const RATE_TRIP: f64 = 15_000.0;
pub const WINDOW_MS: u64 = 10_000;
/// highest throttle level (the kernel passes on 1/16 of the calls)
pub const MAX_LEVEL: u32 = 4;
/// CPU of the helper that no traffic can explain (the cost budgets keep it far below): only then it stops itself
pub const RUNAWAY_PCT: f64 = 30.0;
pub const RUNAWAY_WINDOWS: u32 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Trip {
    Cpu,
    Memory,
}

/// What the helper has to do after a sample
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Ok,
    /// set the kernel throttle to this level (it may also go down again)
    Throttle(u32),
    /// drop all connection state (memory is over the limit)
    Shed,
    Stop(Trip),
}

#[derive(Debug, Clone, Copy)]
pub struct Sample {
    pub at_ms: u64,
    /// CPU time of the helper process so far (user + system), ms
    pub cpu_ms: u64,
    pub rss_kb: u64,
    /// events received so far
    pub events: u64,
}

#[derive(Default)]
pub struct Governor {
    last: Option<Sample>,
    /// consecutive windows over the CPU limit
    over_cpu: u32,
    over_mem: u32,
    /// windows over the CPU limit although the strongest throttle was set
    at_max: u32,
    /// consecutive windows far over the limit at the strongest throttle
    runaway: u32,
    /// consecutive quiet windows (the throttle goes down again after a while)
    calm: u32,
    level: u32,
}

impl Governor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn level(&self) -> u32 {
        self.level
    }

    /// Feed a sample every `WINDOW_MS`.
    /// CPU over the limit: throttle one level further per window; stop only when the strongest throttle did not help for two
    /// more windows. Memory over the limit: drop the state at once; stop only when it stays over for two more windows.
    /// A high event rate alone never stops the helper (the kernel side already sheds it); it raises the throttle.
    pub fn check(&mut self, s: Sample) -> Verdict {
        if s.rss_kb > RSS_TRIP_KB {
            self.over_mem += 1;
            if self.over_mem >= 3 {
                return Verdict::Stop(Trip::Memory);
            }
            if self.over_mem == 1 {
                return Verdict::Shed;
            }
        } else {
            self.over_mem = 0;
        }
        let Some(prev) = self.last.replace(s) else { return Verdict::Ok };
        let dt = s.at_ms.saturating_sub(prev.at_ms).max(1) as f64;
        let cpu_pct = (s.cpu_ms.saturating_sub(prev.cpu_ms)) as f64 * 100.0 / dt;
        let rate = (s.events.saturating_sub(prev.events)) as f64 * 1000.0 / dt;
        if cpu_pct > CPU_TRIP_PCT {
            self.over_cpu += 1;
            self.calm = 0;
            if self.level < MAX_LEVEL {
                self.level += 1;
                return Verdict::Throttle(self.level);
            }
            self.at_max += 1;
            // Traffic from outside must never switch the sensor off (review M8, F1): what is spent per second is bounded by the
            // cost budgets of the reader (decoding, judging) and the kernel rate, so a load that still stays over the limit with the
            // strongest throttle is answered by dropping the state held (every connection is then counted as a gap, the sensor
            // goes on). Only a runaway (many times the limit, window after window) stops the helper: that is a defect, not traffic.
            if cpu_pct > RUNAWAY_PCT {
                self.runaway += 1;
                if self.runaway >= RUNAWAY_WINDOWS {
                    return Verdict::Stop(Trip::Cpu);
                }
            } else {
                self.runaway = 0;
            }
            if self.at_max >= 2 {
                return Verdict::Shed;
            }
            return Verdict::Ok;
        }
        self.runaway = 0;
        self.over_cpu = 0;
        self.at_max = 0;
        if rate > RATE_TRIP {
            self.calm = 0;
            if self.level < MAX_LEVEL {
                self.level += 1;
                return Verdict::Throttle(self.level);
            }
            return Verdict::Ok;
        }
        if self.level > 0 && cpu_pct < CPU_TRIP_PCT / 2.0 && rate < RATE_TRIP / 2.0 {
            self.calm += 1;
            if self.calm >= 6 {
                self.calm = 0;
                self.level -= 1;
                return Verdict::Throttle(self.level);
            }
        } else {
            self.calm = 0;
        }
        Verdict::Ok
    }
}

/// Restart policy of the supervisor: after a trip or a crash wait, longer after each one in a day - but always start again.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Backoff {
    /// unix times of recent stops (last 24 h)
    pub stops: Vec<i64>,
}

/// longest pause between two starts
pub const MAX_PAUSE_SECS: i64 = 6 * 3600;

impl Backoff {
    pub fn note_stop(&mut self, now: i64) {
        self.stops.retain(|t| now - *t < 86_400);
        self.stops.push(now);
    }
    /// seconds to wait before the next start (never "never": the sensor comes back by itself after at most 6 h)
    pub fn wait(&self, now: i64) -> Option<i64> {
        let recent: Vec<i64> = self.stops.iter().copied().filter(|t| now - *t < 86_400).collect();
        let last = recent.iter().max().copied();
        // 15 min after the first stop, one hour after the second, six hours from the third on
        let pause = match recent.len() {
            0 => 0,
            1 => 15 * 60,
            2 => 3600,
            _ => MAX_PAUSE_SECS,
        };
        Some(last.map_or(0, |l| (l + pause - now).max(0)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(at: u64, cpu: u64, rss: u64, ev: u64) -> Sample {
        Sample { at_ms: at, cpu_ms: cpu, rss_kb: rss, events: ev }
    }

    #[test]
    fn quiet_is_fine_and_spike_is_throttled_then_forgiven() {
        let mut g = Governor::new();
        assert_eq!(g.check(s(0, 0, 10_000, 0)), Verdict::Ok);
        assert_eq!(g.check(s(10_000, 50, 10_000, 5000)), Verdict::Ok); // 0.5 %
        assert_eq!(g.check(s(20_000, 400, 10_000, 5500)), Verdict::Throttle(1)); // 3.5 % once: milder first
        // quiet again: after six calm windows the throttle goes down
        let mut cpu = 400;
        let mut back = false;
        for i in 3..10u64 {
            cpu += 20;
            back |= g.check(s(i * 10_000, cpu, 10_000, 5500 + i * 100)) == Verdict::Throttle(0);
        }
        assert!(back);
    }

    /// review M8/F1: traffic alone must not be able to switch the sensor off: CPU over the limit is first answered by the
    /// throttle, then by dropping the state held, again and again - never by a stop
    #[test]
    fn cpu_over_the_limit_throttles_then_sheds_and_never_stops() {
        let mut g = Governor::new();
        g.check(s(0, 0, 1000, 0));
        let mut cpu = 0;
        let mut seen = Vec::new();
        for i in 1..=40u64 {
            cpu += 300 + i * 10; // 3 % growing to 7 % of every window
            seen.push(g.check(s(i * 10_000, cpu, 1000, i * 10)));
        }
        assert_eq!(&seen[..4], &[Verdict::Throttle(1), Verdict::Throttle(2), Verdict::Throttle(3), Verdict::Throttle(4)]);
        assert!(!seen.iter().any(|v| matches!(v, Verdict::Stop(_))), "{seen:?}");
        let first_shed = seen.iter().position(|v| *v == Verdict::Shed).expect("the state is dropped");
        assert!(first_shed >= 5, "four throttle steps and one more window first: {first_shed}");
        assert!(seen[first_shed..].iter().all(|v| *v == Verdict::Shed), "and again in every window that stays over");
    }

    /// a CPU use no traffic can explain (many times the limit for a minute) is a defect: the helper stops, the supervisor starts it again
    #[test]
    fn a_runaway_still_stops_the_helper() {
        let mut g = Governor::new();
        g.check(s(0, 0, 1000, 0));
        let mut cpu = 0;
        let mut stopped = None;
        for i in 1..=20u64 {
            cpu += 5000; // 50 %
            if let Verdict::Stop(t) = g.check(s(i * 10_000, cpu, 1000, i * 10)) {
                stopped = Some((i, t));
                break;
            }
        }
        let (i, t) = stopped.expect("runaway");
        assert_eq!(t, Trip::Cpu);
        assert!(i >= 4 + RUNAWAY_WINDOWS as u64, "{i}");
    }

    #[test]
    fn a_high_event_rate_never_stops_it() {
        let mut g = Governor::new();
        g.check(s(0, 0, 1000, 0));
        for i in 1..=30u64 {
            let v = g.check(s(i * 10_000, i * 10, 1000, i * 400_000)); // 40 000 events/s at 0.1 % CPU
            assert!(!matches!(v, Verdict::Stop(_)), "{i}: {v:?}");
        }
        assert_eq!(g.level(), MAX_LEVEL);
    }

    #[test]
    fn memory_is_shed_first_and_stops_only_when_it_stays_over() {
        let mut g = Governor::new();
        assert_eq!(g.check(s(0, 0, RSS_TRIP_KB + 1, 0)), Verdict::Shed);
        assert_eq!(g.check(s(10_000, 0, RSS_TRIP_KB + 1, 0)), Verdict::Ok);
        assert_eq!(g.check(s(20_000, 0, RSS_TRIP_KB + 1, 0)), Verdict::Stop(Trip::Memory));
        // back under the limit in between: no stop
        let mut g = Governor::new();
        assert_eq!(g.check(s(0, 0, RSS_TRIP_KB + 1, 0)), Verdict::Shed);
        assert_eq!(g.check(s(10_000, 0, 1000, 0)), Verdict::Ok);
        assert_eq!(g.check(s(20_000, 0, RSS_TRIP_KB + 1, 0)), Verdict::Shed);
    }

    #[test]
    fn backoff_grows_but_never_gives_up() {
        let mut b = Backoff::default();
        assert_eq!(b.wait(1000), Some(0));
        b.note_stop(1000);
        assert_eq!(b.wait(1000), Some(900));
        assert_eq!(b.wait(2000), Some(0));
        b.note_stop(2000);
        assert_eq!(b.wait(2000), Some(3600));
        b.note_stop(6000);
        // the third stop of a day: six hours, then it starts again by itself (before: off until a person came back)
        assert_eq!(b.wait(7000), Some(MAX_PAUSE_SECS - 1000));
        assert_eq!(b.wait(6000 + MAX_PAUSE_SECS), Some(0));
        for i in 0..50 {
            b.note_stop(10_000 + i);
        }
        assert!(b.wait(10_100).is_some());
        // a day later it forgets
        assert_eq!(b.wait(1000 + 86_401 + 6000 + 100), Some(0));
    }
}
