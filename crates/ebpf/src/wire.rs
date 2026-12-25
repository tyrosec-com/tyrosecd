//! Pipe protocol between the sensor helper (child process `tyrosecd ebpf-worker`) and the agent, plus the helper's
//! configuration. Frames: `[type u8][len u32 LE][payload]`, `len` at most `MAX_FRAME`. The helper only forwards the raw
//! ring buffer bytes; the agent parses them with the bounded parser in `events.rs`.

use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};

pub const T_READY: u8 = 1;
pub const T_EVENTS: u8 = 2;
pub const T_STATS: u8 = 3;
pub const T_FATAL: u8 = 4;
pub const MAX_FRAME: usize = 256 * 1024;

/// Sensor groups, in the order of the kernel side (`G_EXEC` ...)
pub const GROUPS: [&str; 4] = ["exec", "net", "udp", "integrity"];

/// Configuration of the helper (JSON on the command line of the child; never contains secrets)
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct WorkerCfg {
    /// requested groups (`exec`, `net`, `udp`, `integrity`)
    pub sensors: Vec<String>,
    /// ring buffer size in KiB (power of two, 64..4096)
    pub ring_kb: u32,
    /// events per second and CPU and group (kernel side rate limit), indexed like `GROUPS`
    pub limits: [u32; 4],
    pub udp_interval_s: u32,
    /// wait between two reads while events arrive / while idle (batching: one wake-up per event costs ~50x more CPU)
    pub busy_ms: u64,
    pub idle_ms: u64,
    /// run the exec self test (the helper starts a marked program and must see it)
    pub selftest: bool,
    /// the agent's PID: the helper ends when it changes (parent death)
    pub parent_pid: u32,
    /// seconds between two statistic frames
    pub stats_s: u64,
    /// test hook: do not load the object, behave as if the kernel rejected it
    #[serde(default)]
    pub inject: String,
}

impl Default for WorkerCfg {
    fn default() -> Self {
        WorkerCfg {
            sensors: vec!["exec".into()],
            ring_kb: 512,
            limits: [2000, 500, 500, 200],
            udp_interval_s: 10,
            busy_ms: 20,
            idle_ms: 100,
            selftest: true,
            parent_pid: 0,
            stats_s: 5,
            inject: String::new(),
        }
    }
}

impl WorkerCfg {
    pub fn group_on(&self, g: &str) -> bool {
        self.sensors.iter().any(|s| s == g)
    }
    /// Values the helper accepts (it is started by the agent, but the checks cost nothing)
    pub fn sane(&self) -> bool {
        (64..=4096).contains(&self.ring_kb)
            && self.ring_kb.is_power_of_two()
            && self.sensors.iter().all(|s| GROUPS.contains(&s.as_str()))
            && (1..=3600).contains(&self.stats_s)
            && (5..=1000).contains(&self.busy_ms)
            && (5..=2000).contains(&self.idle_ms)
    }
}

pub fn write_frame<W: Write>(w: &mut W, ty: u8, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "frame too large"));
    }
    let mut h = [0u8; 5];
    h[0] = ty;
    h[1..5].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    w.write_all(&h)?;
    w.write_all(payload)?;
    w.flush()
}

/// `Ok(None)` at a clean end of the stream; an oversized length is an error (a damaged or hostile stream)
pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut h = [0u8; 5];
    match r.read_exact(&mut h) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes([h[1], h[2], h[3], h[4]]) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut p = vec![0u8; len];
    r.read_exact(&mut p)?;
    Ok(Some((h[0], p)))
}

/// `Ready` frame: what the helper loaded
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Ready {
    pub attached: Vec<String>,
    /// program name -> error text (verifier, missing symbol ...); a failed program is not fatal
    pub failed: Vec<(String, String)>,
    /// `ok`, `failed`, `skipped`
    pub selftest: String,
    pub kernel: String,
    pub ring_kb: u32,
    pub obj_bytes: usize,
    pub self_tgid: u32,
}

/// `Stats` frame: kernel counters per group `[ok, ring_full, rate_limited, filtered]`, forwarded events and the
/// helper's own resource use
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct WStats {
    pub kernel: [[u64; 4]; 4],
    /// ended processes counted in the kernel (no events, review M3)
    #[serde(default)]
    pub exits: u64,
    pub forwarded: u64,
    pub bytes: u64,
    pub rss_kb: u64,
    pub cpu_ms: u64,
    pub uptime_s: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Fatal {
    /// `no_object`, `no_btf`, `load_rejected`, `attach_failed`, `selftest_failed`, `bad_config`, `inject`
    pub reason: String,
    pub detail: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip_and_limits() {
        let mut v = Vec::new();
        write_frame(&mut v, T_EVENTS, b"abc").unwrap();
        write_frame(&mut v, T_STATS, b"{}").unwrap();
        let mut r = &v[..];
        assert_eq!(read_frame(&mut r).unwrap(), Some((T_EVENTS, b"abc".to_vec())));
        assert_eq!(read_frame(&mut r).unwrap(), Some((T_STATS, b"{}".to_vec())));
        assert_eq!(read_frame(&mut r).unwrap(), None);
        // hostile length
        let bad = [T_EVENTS, 0xff, 0xff, 0xff, 0x7f];
        assert!(read_frame(&mut &bad[..]).is_err());
        // truncated payload
        let cut = [T_EVENTS, 10, 0, 0, 0, 1, 2];
        assert!(read_frame(&mut &cut[..]).is_err());
        assert!(write_frame(&mut Vec::new(), 1, &vec![0u8; MAX_FRAME + 1]).is_err());
    }

    #[test]
    fn config_validation() {
        let mut c = WorkerCfg::default();
        assert!(c.sane());
        c.ring_kb = 100;
        assert!(!c.sane());
        c.ring_kb = 512;
        c.sensors.push("nope".into());
        assert!(!c.sane());
        let j = serde_json::to_string(&WorkerCfg::default()).unwrap();
        assert_eq!(serde_json::from_str::<WorkerCfg>(&j).unwrap(), WorkerCfg::default());
    }
}
