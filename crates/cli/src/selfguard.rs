//! Self-protection of the agent (0.9.15, rule review RB-3): an agent that is throttled, frozen or disabled is as
//! blind as a stopped one, but sends no stop report.
//!
//! Every minute (only when running as the systemd service) the agent reads – without starting any process –
//! - the effective limits of its own cgroup (memory.max/high, cpu.max, pids.max; cgroup v1 equivalents),
//! - whether the service is still enabled (`multi-user.target.wants` link) and not masked,
//! - drop-ins it did not write itself: runtime properties (`systemctl set-property --runtime`, under
//!   `/run/systemd/system.control`), runtime drop-ins under `/run/systemd/system/tyrosecd.service.d`, unknown files next
//!   to `actions.conf` and the agent's own `50-*.conf` limits, global `service.d` drop-ins with resource settings,
//! - gaps in its own clock: a 1-second ticker that wakes up much later while the system was not suspended means the
//!   whole agent was frozen (cgroup freezer, SIGSTOP) – reported once it runs again.
//!
//! Findings go to the central server as a detection (`agent_throttled`, `agent_suspended`), once per new finding
//! (also across restarts); the current values are part of the inventory (`agent.unit`).

use std::path::Path;
use std::time::Duration;

/// Lowest values any install.sh ever wrote (small servers: MemoryMax 128M; installations before 0.9.5: MemoryHigh 128M,
/// CPUQuota 50 %, TasksMax 64). Below them the agent was throttled on purpose.
const MIN_MEMORY: u64 = 128 << 20;
const MIN_CPU_PCT: u32 = 50;
const MIN_TASKS: u64 = 64;

/// Drop-ins the agent writes itself (`tyrosecd actions …`, unitlimits via `systemctl set-property`)
const OWN_DROPINS: &[&str] = &["actions.conf", "ebpf.conf", "50-MemoryHigh.conf", "50-MemoryMax.conf", "50-CPUQuota.conf", "50-TasksMax.conf"];
/// Resource settings in a global drop-in (`service.d`) that could throttle every service including the agent
const LIMIT_KEYS: &[&str] = &["CPUQuota", "MemoryMax", "MemoryHigh", "MemoryLimit", "TasksMax", "IOReadBandwidthMax", "IOWriteBandwidthMax",
    "IOReadIOPSMax", "IOWriteIOPSMax", "AllowedCPUs", "CPUWeight", "IOWeight", "BlockIOWeight", "LimitNOFILE", "LimitNPROC"];

#[derive(serde::Serialize, Clone, Default, Debug, PartialEq)]
pub struct UnitView {
    /// effective limits of the agent's cgroup (None = unlimited or unknown)
    pub memory_max_mb: Option<u64>,
    pub memory_high_mb: Option<u64>,
    pub cpu_quota_pct: Option<u32>,
    pub tasks_max: Option<u64>,
    /// None: not installed by install.sh (no unit file in /etc/systemd/system)
    pub enabled: Option<bool>,
    /// activation links found (`<target>.wants|requires/tyrosecd.service`)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub enabled_via: Vec<String>,
    pub masked: bool,
    pub foreign_dropins: Vec<String>,
    /// capabilities the service is missing compared with the current install.sh (bounding set of this process)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub caps_missing: Vec<String>,
    /// longest stretch the agent was frozen since the start (seconds) and when it ended (Unix seconds)
    pub suspended_s: u64,
    pub suspended_at: i64,
}

impl UnitView {
    /// Findings: limits below the lowest install.sh defaults, disabled, masked, foreign drop-ins
    pub fn findings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(m) = self.memory_max_mb.filter(|m| m << 20 < MIN_MEMORY) {
            out.push(format!("memory limit {m} MB (MemoryMax; installer: at least 128 MB)"));
        }
        if let Some(m) = self.memory_high_mb.filter(|m| m << 20 < MIN_MEMORY) {
            out.push(format!("memory throttle {m} MB (MemoryHigh; installer: none)"));
        }
        if let Some(c) = self.cpu_quota_pct.filter(|c| *c < MIN_CPU_PCT) {
            out.push(format!("CPU quota {c} % (CPUQuota; installer: 100 %)"));
        }
        if let Some(t) = self.tasks_max.filter(|t| *t < MIN_TASKS) {
            out.push(format!("task limit {t} (TasksMax; installer: 256)"));
        }
        if self.enabled == Some(false) {
            out.push("service disabled – it will not start after the next reboot (systemctl disable)".into());
        }
        if self.masked {
            out.push("service masked – it cannot be started (systemctl mask)".into());
        }
        for d in &self.foreign_dropins {
            out.push(format!("drop-in not written by the agent: {d}"));
        }
        out
    }
}

/// "max" → None, otherwise the number
fn num(s: &str) -> Option<u64> {
    let s = s.trim();
    if s == "max" || s.is_empty() {
        return None;
    }
    s.parse().ok()
}

/// cgroup v2 `cpu.max` ("50000 100000", "max 100000") → percent of one core
fn cpu_pct(cpu_max: &str) -> Option<u32> {
    let mut it = cpu_max.split_whitespace();
    let quota = num(it.next()?)?;
    let period = num(it.next().unwrap_or("100000")).filter(|p| *p > 0)?;
    Some((quota * 100 / period) as u32)
}

/// Read the limits of the own cgroup below `cg_root` (normally /sys/fs/cgroup) from the content of /proc/self/cgroup
pub fn limits(cg_root: &str, proc_cgroup: &str, v: &mut UnitView) {
    let rd = |p: String| std::fs::read_to_string(p).ok();
    // cgroup v2: "0::/system.slice/tyrosecd.service"
    if let Some(path) = proc_cgroup.lines().find_map(|l| l.strip_prefix("0::")) {
        let dir = format!("{cg_root}{}", path.trim_end_matches('/'));
        if Path::new(&format!("{dir}/cgroup.procs")).exists() {
            v.memory_max_mb = rd(format!("{dir}/memory.max")).and_then(|s| num(&s)).map(|b| b >> 20);
            v.memory_high_mb = rd(format!("{dir}/memory.high")).and_then(|s| num(&s)).map(|b| b >> 20);
            v.cpu_quota_pct = rd(format!("{dir}/cpu.max")).and_then(|s| cpu_pct(&s));
            v.tasks_max = rd(format!("{dir}/pids.max")).and_then(|s| num(&s));
            return;
        }
    }
    // cgroup v1: "4:memory:/system.slice/tyrosecd.service", "3:cpu,cpuacct:/…", "7:pids:/…"
    let ctl = |name: &str| {
        proc_cgroup.lines().find_map(|l| {
            let mut p = l.splitn(3, ':');
            let (_, c, path) = (p.next()?, p.next()?, p.next()?);
            c.split(',').any(|x| x == name).then(|| format!("{cg_root}/{c}{}", path.trim_end_matches('/')))
        })
    };
    if let Some(d) = ctl("memory") {
        // "unlimited" is a huge number (PAGE_COUNTER_MAX)
        v.memory_max_mb = rd(format!("{d}/memory.limit_in_bytes")).and_then(|s| num(&s)).filter(|b| *b < 1 << 60).map(|b| b >> 20);
    }
    if let Some(d) = ctl("cpu") {
        let q = rd(format!("{d}/cpu.cfs_quota_us")).and_then(|s| s.trim().parse::<i64>().ok()).filter(|q| *q > 0);
        let p = rd(format!("{d}/cpu.cfs_period_us")).and_then(|s| s.trim().parse::<i64>().ok()).filter(|p| *p > 0);
        if let (Some(q), Some(p)) = (q, p) {
            v.cpu_quota_pct = Some((q * 100 / p) as u32);
        }
    }
    if let Some(d) = ctl("pids") {
        v.tasks_max = rd(format!("{d}/pids.max")).and_then(|s| num(&s));
    }
}

/// Every `*.wants/` or `*.requires/` entry for the unit (any target, /etc and the vendor dirs).
/// Only directory listings, no systemctl call.
fn activation_links(root: &str) -> Vec<String> {
    let mut out = Vec::new();
    for base in ["/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"] {
        let Ok(rd) = std::fs::read_dir(format!("{root}{base}")) else { continue };
        for e in rd.flatten().take(1000) {
            let n = e.file_name().to_string_lossy().into_owned();
            if !(n.ends_with(".wants") || n.ends_with(".requires")) {
                continue;
            }
            let link = format!("{base}/{n}/tyrosecd.service");
            if std::fs::symlink_metadata(format!("{root}{link}")).is_ok() {
                out.push(link);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Enabled/masked state and foreign drop-ins below `root` ("" = live system)
pub fn unit_files(root: &str, v: &mut UnitView) {
    let p = |s: &str| format!("{root}{s}");
    let unit = p("/etc/systemd/system/tyrosecd.service");
    let is_null = |f: &str| std::fs::read_link(f).is_ok_and(|t| t == Path::new("/dev/null"));
    v.masked = is_null(&unit) || is_null(&p("/run/systemd/system/tyrosecd.service"));
    if std::fs::symlink_metadata(&unit).is_ok_and(|m| m.is_file()) {
        v.enabled_via = activation_links(root);
        v.enabled = Some(!v.enabled_via.is_empty());
    }
    let mut foreign = Vec::new();
    let list = |dir: &str| -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(p(dir))
            .map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".conf")).collect())
            .unwrap_or_default();
        names.sort();
        names
    };
    for dir in ["/etc/systemd/system/tyrosecd.service.d", "/etc/systemd/system.control/tyrosecd.service.d"] {
        foreign.extend(list(dir).into_iter().filter(|n| !OWN_DROPINS.contains(&n.as_str())).map(|n| format!("{dir}/{n}")));
    }
    // runtime drop-ins: never written by the agent or the installer
    for dir in ["/run/systemd/system.control/tyrosecd.service.d", "/run/systemd/system/tyrosecd.service.d", "/run/systemd/transient/tyrosecd.service.d"] {
        foreign.extend(list(dir).into_iter().map(|n| format!("{dir}/{n}")));
    }
    // global drop-ins for every service: only with resource settings
    for dir in ["/etc/systemd/system/service.d", "/run/systemd/system/service.d"] {
        for n in list(dir) {
            let f = format!("{dir}/{n}");
            let c = std::fs::read_to_string(p(&f)).unwrap_or_default();
            if c.lines().map(str::trim).any(|l| !l.starts_with('#') && LIMIT_KEYS.iter().any(|k| l.starts_with(&format!("{k}=")))) {
                foreign.push(f);
            }
        }
    }
    v.foreign_dropins = foreign;
}

/// Capabilities of the current unit (install.sh) missing from the bounding set (`CapBnd` in /proc/self/status).
/// Only CAP_NET_RAW (13) is checked: it is the one older installations lack and blocking depends on.
pub fn caps_missing(status: &str) -> Vec<String> {
    let Some(bnd) = status.lines().find_map(|l| l.strip_prefix("CapBnd:")).and_then(|h| u64::from_str_radix(h.trim(), 16).ok()) else { return Vec::new() };
    let mut out = Vec::new();
    if bnd & (1 << 13) == 0 && bnd & (1 << 12) != 0 {
        out.push("CAP_NET_RAW".to_string());
    }
    out
}

pub fn view() -> UnitView {
    let mut v = UnitView::default();
    limits("/sys/fs/cgroup", &std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default(), &mut v);
    unit_files("", &mut v);
    if std::env::var_os("INVOCATION_ID").is_some() {
        v.caps_missing = caps_missing(&std::fs::read_to_string("/proc/self/status").unwrap_or_default());
    }
    let s = SUSPENDED.lock().unwrap_or_else(|e| e.into_inner());
    (v.suspended_s, v.suspended_at) = *s;
    v
}

/// Longest freeze seen since the start (seconds, end as Unix seconds)
static SUSPENDED: std::sync::Mutex<(u64, i64)> = std::sync::Mutex::new((0, 0));

fn clock(id: libc::clockid_t) -> Duration {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime only writes into the given timespec
    unsafe { libc::clock_gettime(id, &mut ts) };
    Duration::new(ts.tv_sec.max(0) as u64, ts.tv_nsec.clamp(0, 999_999_999) as u32)
}

/// Gap of a 1-second ticker: (monotonic delta, boottime delta) → seconds the agent was not running while the system
/// was. Suspend/hibernation advances only CLOCK_BOOTTIME and is not counted.
pub fn frozen_for(mono: Duration, boot: Duration, tick: Duration) -> Option<u64> {
    let late = mono.checked_sub(tick)?;
    let suspend = boot.saturating_sub(mono);
    (late >= FREEZE_MIN && suspend < Duration::from_secs(2)).then_some(late.as_secs())
}

/// A ticker this late counts as a freeze (heavy load delays a 1-second sleep by far less)
const FREEZE_MIN: Duration = Duration::from_secs(30);

/// Fingerprint of a set of findings (FNV-1a), for "report once"
fn fingerprint(f: &[String]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in f.join("\n").bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

/// Start the self-check (only as the systemd service). `report`: detection to the central server.
pub fn start(data_dir: &str, stop: std::sync::Arc<std::sync::atomic::AtomicBool>, report: impl Fn(tyrosd_proto::Detection) + Send + 'static) {
    if std::env::var_os("INVOCATION_ID").is_none() {
        return;
    }
    let seen_file = Path::new(data_dir).join("selfguard.last");
    let _ = std::thread::Builder::new().name("selfguard".into()).spawn(move || {
        use std::sync::atomic::Ordering;
        let mut last = std::fs::read_to_string(&seen_file).unwrap_or_default().trim().to_string();
        // after unitlimits (60 s after the start), which may write its own drop-ins
        let mut next_check = std::time::Instant::now() + Duration::from_secs(90);
        let (mut mono, mut boot) = (clock(libc::CLOCK_MONOTONIC), clock(libc::CLOCK_BOOTTIME));
        while !stop.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_secs(1));
            let (m, b) = (clock(libc::CLOCK_MONOTONIC), clock(libc::CLOCK_BOOTTIME));
            if let Some(s) = frozen_for(m.saturating_sub(mono), b.saturating_sub(boot), Duration::from_secs(1)) {
                let now = tyrosd_core::now_ns() / 1_000_000_000;
                {
                    let mut g = SUSPENDED.lock().unwrap_or_else(|e| e.into_inner());
                    if s >= g.0 {
                        *g = (s, now);
                    }
                }
                crate::monitor::log(format!("Agent was frozen for {s} s (cgroup freezer, SIGSTOP or the whole service stopped from running)"));
                report(tyrosd_proto::Detection {
                    rule: "agent_suspended".into(),
                    severity: "high".into(),
                    title: format!("tyrosec agent was frozen for {s} s – monitoring paused"),
                    detail: format!(
                        "The agent did not run for {s} seconds while the system kept running (no suspend). Typical causes: \
                         `systemctl freeze tyrosecd`, a frozen cgroup or SIGSTOP. Events of that period may be missing; \
                         a reconciliation scan follows."
                    ),
                    key: format!("agent_suspended|{now}"),
                    ..Default::default()
                });
            }
            (mono, boot) = (m, b);
            if std::time::Instant::now() < next_check {
                continue;
            }
            next_check = std::time::Instant::now() + Duration::from_secs(60);
            let f = view().findings();
            let fp = if f.is_empty() { String::new() } else { fingerprint(&f) };
            if fp == last {
                continue;
            }
            if !f.is_empty() {
                crate::monitor::log(format!("Agent service weakened: {}", f.join("; ")));
                report(tyrosd_proto::Detection {
                    rule: "agent_throttled".into(),
                    severity: "high".into(),
                    title: "tyrosec agent throttled or disabled – monitoring may be blind".into(),
                    detail: format!(
                        "{}\nCheck with: systemctl show tyrosecd -p MemoryMax -p CPUQuotaPerSecUSec -p TasksMax -p DropInPaths; \
                         systemctl is-enabled tyrosecd. Running the installer again restores the unit.",
                        f.join("\n")
                    ),
                    key: format!("agent_throttled|{fp}"),
                    ..Default::default()
                });
            }
            last = fp;
            let _ = std::fs::write(&seen_file, &last);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// fresh temporary directory (removed when dropped)
    struct Tmp(std::path::PathBuf);
    impl Tmp {
        fn new(tag: &str) -> Tmp {
            let p = std::env::temp_dir().join(format!("tyrosd-selfguard-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Tmp(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn limits_v2_and_v1() {
        let d = Tmp::new("limits");
        let r = d.path().to_str().unwrap();
        let g = format!("{r}/system.slice/tyrosecd.service");
        std::fs::create_dir_all(&g).unwrap();
        std::fs::write(format!("{g}/cgroup.procs"), "1\n").unwrap();
        std::fs::write(format!("{g}/memory.max"), "402653184\n").unwrap();
        std::fs::write(format!("{g}/memory.high"), "max\n").unwrap();
        std::fs::write(format!("{g}/cpu.max"), "100000 100000\n").unwrap();
        std::fs::write(format!("{g}/pids.max"), "256\n").unwrap();
        let mut v = UnitView::default();
        limits(r, "0::/system.slice/tyrosecd.service\n", &mut v);
        assert_eq!((v.memory_max_mb, v.memory_high_mb, v.cpu_quota_pct, v.tasks_max), (Some(384), None, Some(100), Some(256)));
        assert!(v.findings().is_empty());
        // throttled with set-property: CPUQuota=1%, MemoryMax=16M, TasksMax=8
        std::fs::write(format!("{g}/cpu.max"), "1000 100000\n").unwrap();
        std::fs::write(format!("{g}/memory.max"), "16777216\n").unwrap();
        std::fs::write(format!("{g}/pids.max"), "8\n").unwrap();
        limits(r, "0::/system.slice/tyrosecd.service\n", &mut v);
        assert_eq!(v.findings().len(), 3, "{:?}", v.findings());

        // cgroup v1
        for (c, f, val) in [("memory", "memory.limit_in_bytes", "9223372036854771712"), ("cpu,cpuacct", "cpu.cfs_quota_us", "20000"),
            ("cpu,cpuacct", "cpu.cfs_period_us", "100000"), ("pids", "pids.max", "max")] {
            let dir = format!("{r}/{c}/system.slice/tyrosecd.service");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(format!("{dir}/{f}"), val).unwrap();
        }
        let mut v = UnitView::default();
        limits(r, "7:pids:/system.slice/tyrosecd.service\n4:memory:/system.slice/tyrosecd.service\n3:cpu,cpuacct:/system.slice/tyrosecd.service\n", &mut v);
        assert_eq!((v.memory_max_mb, v.cpu_quota_pct, v.tasks_max), (None, Some(20), None));
        assert_eq!(v.findings(), vec!["CPU quota 20 % (CPUQuota; installer: 100 %)".to_string()]);
    }

    #[test]
    fn missing_net_raw_from_the_bounding_set() {
        // old unit: …NET_ADMIN (12) without NET_RAW (13)
        assert_eq!(caps_missing("CapBnd: 0000000000281000\n"), vec!["CAP_NET_RAW".to_string()]);
        assert!(caps_missing("CapBnd: 0000000000283000\n").is_empty());
        assert!(caps_missing("CapBnd: 000001ffffffffff\n").is_empty(), "root shell / unrestricted");
        assert!(caps_missing("").is_empty());
    }

    #[test]
    fn disabled_masked_and_foreign_dropins() {
        let d = Tmp::new("units");
        let r = d.path().to_str().unwrap();
        let mk = |p: &str, c: &str| {
            let f = format!("{r}{p}");
            std::fs::create_dir_all(Path::new(&f).parent().unwrap()).unwrap();
            std::fs::write(f, c).unwrap();
        };
        mk("/etc/systemd/system/tyrosecd.service", "[Service]\n");
        mk("/etc/systemd/system/tyrosecd.service.d/actions.conf", "[Service]\n");
        mk("/etc/systemd/system.control/tyrosecd.service.d/50-CPUQuota.conf", "[Service]\nCPUQuota=100%\n");
        mk("/etc/systemd/system/service.d/10-timeout.conf", "[Service]\nTimeoutStopSec=30\n");
        std::fs::create_dir_all(format!("{r}/etc/systemd/system/multi-user.target.wants")).unwrap();
        std::os::unix::fs::symlink("/etc/systemd/system/tyrosecd.service", format!("{r}/etc/systemd/system/multi-user.target.wants/tyrosecd.service")).unwrap();
        let mut v = UnitView::default();
        unit_files(r, &mut v);
        assert_eq!(v.enabled, Some(true));
        assert!(!v.masked);
        assert!(v.findings().is_empty(), "own drop-ins and a harmless global one: {:?}", v.findings());

        // disabled, runtime property, foreign drop-in, global CPU quota
        std::fs::remove_file(format!("{r}/etc/systemd/system/multi-user.target.wants/tyrosecd.service")).unwrap();
        mk("/run/systemd/system.control/tyrosecd.service.d/50-CPUQuota.conf", "[Service]\nCPUQuota=1%\n");
        mk("/etc/systemd/system/tyrosecd.service.d/zz-override.conf", "[Service]\nExecStart=\nExecStart=/bin/true\n");
        mk("/run/systemd/system/service.d/limit.conf", "[Service]\nCPUQuota=1%\n");
        let mut v = UnitView::default();
        unit_files(r, &mut v);
        assert_eq!(v.enabled, Some(false));
        let f = v.findings();
        assert_eq!(f.len(), 4, "{f:?}");
        assert!(f.iter().any(|x| x.contains("/run/systemd/system.control/tyrosecd.service.d/50-CPUQuota.conf")));
        assert!(f.iter().any(|x| x.contains("zz-override.conf")));
        assert!(f.iter().any(|x| x.contains("/run/systemd/system/service.d/limit.conf")));

        // enabled through another target (WantedBy=default.target) or a vendor wants dir
        std::fs::create_dir_all(format!("{r}/etc/systemd/system/default.target.wants")).unwrap();
        std::os::unix::fs::symlink("/etc/systemd/system/tyrosecd.service", format!("{r}/etc/systemd/system/default.target.wants/tyrosecd.service")).unwrap();
        let mut v = UnitView::default();
        unit_files(r, &mut v);
        assert_eq!(v.enabled, Some(true));
        assert_eq!(v.enabled_via, vec!["/etc/systemd/system/default.target.wants/tyrosecd.service".to_string()]);
        std::fs::remove_file(format!("{r}/etc/systemd/system/default.target.wants/tyrosecd.service")).unwrap();
        std::fs::create_dir_all(format!("{r}/usr/lib/systemd/system/multi-user.target.wants")).unwrap();
        std::os::unix::fs::symlink("../tyrosecd.service", format!("{r}/usr/lib/systemd/system/multi-user.target.wants/tyrosecd.service")).unwrap();
        let mut v = UnitView::default();
        unit_files(r, &mut v);
        assert_eq!(v.enabled, Some(true));
        std::fs::remove_file(format!("{r}/usr/lib/systemd/system/multi-user.target.wants/tyrosecd.service")).unwrap();

        // runtime mask
        std::fs::create_dir_all(format!("{r}/run/systemd/system")).unwrap();
        std::os::unix::fs::symlink("/dev/null", format!("{r}/run/systemd/system/tyrosecd.service")).unwrap();
        unit_files(r, &mut v);
        assert!(v.masked);
    }

    #[test]
    fn freeze_but_not_suspend_or_load() {
        let s = Duration::from_secs;
        assert_eq!(frozen_for(s(121), s(121), s(1)), Some(120));
        assert_eq!(frozen_for(s(3), s(3), s(1)), None, "load delays a tick by seconds at most");
        // suspended laptop: boottime advanced, monotonic did not
        assert_eq!(frozen_for(s(1), s(3600), s(1)), None);
        assert_eq!(frozen_for(s(61), s(3661), s(1)), None);
        assert_ne!(fingerprint(&["a".into()]), fingerprint(&["b".into()]));
    }
}
