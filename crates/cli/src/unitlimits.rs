//! Resource limits of older installations (0.9.12).
//!
//! The self-update only replaces the program file; the systemd unit is written by `install.sh`. Servers installed
//! before 0.9.5 therefore still run with the old limits (MemoryHigh 128M, MemoryMax 256M, CPUQuota 50 %, TasksMax 64).
//! MemoryHigh throttled the agent into a 50-minute standstill under load (purple-team test 2026-12-02) and TasksMax 64
//! is too tight for the thread count of current versions.
//!
//! Once after the start, the agent compares its unit with the current values and corrects **only values that are
//! exactly the old defaults of install.sh** – limits an administrator set on purpose stay untouched. The correction
//! uses `systemctl set-property` (resource properties only, takes effect at once, no daemon-reload, no restart, so no
//! restart loop); systemd stores it as a drop-in in /etc/systemd/system.control. Settings that cannot be changed this
//! way (Restart=always, StartLimitIntervalSec=0) are only reported: running install.sh again updates the whole unit.
//!
//! Small servers: the memory cap follows the installed RAM like install.sh does (20 %, at least 128M, at most 384M)
//! and is only ever raised, never lowered – a 1 GB server keeps its old 256M.

use std::process::Command;
use std::time::Duration;

const UNIT: &str = "tyrosecd.service";

/// (property as shown by `systemctl show`, old default of install.sh, property to set, current value)
const OLD_DEFAULTS: &[(&str, &str, &str, &str)] = &[
    ("MemoryHigh", "134217728", "MemoryHigh", "infinity"),
    ("CPUQuotaPerSecUSec", "500ms", "CPUQuota", "100%"),
    ("TasksMax", "64", "TasksMax", "256"),
];
/// Old MemoryMax default of install.sh (256M)
const OLD_MEMORY_MAX: u64 = 256;

/// Memory cap for the installed RAM in MB, same rule as install.sh: 20 % of RAM, at least 128M, at most 384M
pub fn memory_cap_mb(ram_kb: u64) -> u64 {
    (ram_kb / 1024 / 5).clamp(128, 384)
}

/// Installed RAM in kB (MemTotal from /proc/meminfo)
fn ram_kb() -> Option<u64> {
    let m = std::fs::read_to_string("/proc/meminfo").ok()?;
    m.lines().find_map(|l| l.strip_prefix("MemTotal:"))?.split_whitespace().next()?.parse().ok()
}

/// Corrections for the output of `systemctl show` (key=value lines): `Property=value` arguments for set-property.
/// `ram_kb`: installed RAM; the old MemoryMax is only raised if the RAM-based cap is higher.
pub fn fixes(show: &str, ram_kb: u64) -> Vec<String> {
    let get = |k: &str| show.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix('=')).map(str::trim);
    let mut out: Vec<String> =
        OLD_DEFAULTS.iter().filter(|(shown, old, _, _)| get(shown) == Some(*old)).map(|(_, _, set, new)| format!("{set}={new}")).collect();
    let cap = memory_cap_mb(ram_kb);
    if get("MemoryMax") == Some(&(OLD_MEMORY_MAX * 1024 * 1024).to_string()) && cap > OLD_MEMORY_MAX {
        out.insert(out.iter().position(|f| f.starts_with("MemoryHigh")).map_or(0, |i| i + 1), format!("MemoryMax={cap}M"));
    }
    out
}

/// Old settings that `set-property` cannot change (reported, install.sh changes them)
pub fn outdated(show: &str) -> Vec<&'static str> {
    let get = |k: &str| show.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix('=')).map(str::trim);
    let mut out = Vec::new();
    if get("Restart").is_some_and(|v| v != "always") {
        out.push("Restart");
    }
    if get("StartLimitIntervalUSec").is_some_and(|v| v != "0" && v != "infinity") {
        out.push("StartLimitIntervalSec");
    }
    out
}

fn systemctl(args: &[&str], timeout: Duration) -> Option<tyrosd_core::cmd::Output> {
    tyrosd_core::cmd::output(Command::new("systemctl").args(args), timeout, 64 * 1024)
}

/// Compare and correct once (only when running as the systemd service). → message for the central server if
/// something was changed or is outdated
pub fn refresh() -> Option<String> {
    std::env::var_os("INVOCATION_ID")?;
    let show = systemctl(
        &["show", UNIT, "-p", "MemoryHigh", "-p", "MemoryMax", "-p", "CPUQuotaPerSecUSec", "-p", "TasksMax", "-p", "Restart", "-p", "StartLimitIntervalUSec"],
        Duration::from_secs(10),
    )?;
    if !show.status.success() {
        return None;
    }
    let text = show.text();
    let (set, old) = (fixes(&text, ram_kb().unwrap_or(0)), outdated(&text));
    let mut msg = Vec::new();
    if !set.is_empty() {
        let mut args = vec!["set-property", UNIT];
        args.extend(set.iter().map(String::as_str));
        match systemctl(&args, Duration::from_secs(20)) {
            Some(o) if o.status.success() => msg.push(format!("service limits updated to the current defaults: {}", set.join(" "))),
            _ => msg.push(format!("service limits outdated, update failed ({})", set.join(" "))),
        }
    }
    if !old.is_empty() {
        msg.push(format!("service unit outdated ({}) – run the installer again to update it", old.join(", ")));
    }
    (!msg.is_empty()).then(|| msg.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: &str = "MemoryHigh=134217728\nMemoryMax=268435456\nCPUQuotaPerSecUSec=500ms\nTasksMax=64\nRestart=on-failure\nStartLimitIntervalUSec=5min\n";
    const NEW: &str = "MemoryHigh=infinity\nMemoryMax=402653184\nCPUQuotaPerSecUSec=1s\nTasksMax=256\nRestart=always\nStartLimitIntervalUSec=0\n";

    const GB: u64 = 1024 * 1024;

    #[test]
    fn old_unit_gets_current_limits() {
        assert_eq!(fixes(OLD, 4 * GB), vec!["MemoryHigh=infinity", "MemoryMax=384M", "CPUQuota=100%", "TasksMax=256"]);
        assert_eq!(outdated(OLD), vec!["Restart", "StartLimitIntervalSec"]);
    }

    #[test]
    fn current_unit_is_left_alone() {
        assert!(fixes(NEW, 8 * GB).is_empty());
        assert!(outdated(NEW).is_empty());
        // systemd versions that print "infinity" for an unlimited start interval
        assert!(outdated("Restart=always\nStartLimitIntervalUSec=infinity\n").is_empty());
    }

    #[test]
    fn values_set_by_the_administrator_are_kept() {
        // MemoryMax 1G and TasksMax 128 on purpose; MemoryHigh off; only the CPU quota is still the old default
        let custom = "MemoryHigh=infinity\nMemoryMax=1073741824\nCPUQuotaPerSecUSec=500ms\nTasksMax=128\n";
        assert_eq!(fixes(custom, 4 * GB), vec!["CPUQuota=100%"]);
        // stricter than before: not raised
        assert!(fixes("MemoryMax=201326592\nTasksMax=32\nCPUQuotaPerSecUSec=200ms\n", 4 * GB).is_empty());
        assert!(fixes("", 4 * GB).is_empty());
    }

    #[test]
    fn small_servers_get_a_ram_based_cap_and_are_never_lowered() {
        assert_eq!(memory_cap_mb(512 * 1024), 128);
        assert_eq!(memory_cap_mb(GB), 204);
        assert_eq!(memory_cap_mb(3 * GB / 2), 307);
        assert_eq!(memory_cap_mb(2 * GB), 384);
        assert_eq!(memory_cap_mb(64 * GB), 384);
        // 1 GB: the cap (204M) is below the old 256M → MemoryMax stays, the rest is still updated
        assert_eq!(fixes(OLD, GB), vec!["MemoryHigh=infinity", "CPUQuota=100%", "TasksMax=256"]);
        // 1.5 GB: raised to 307M, not to 384M
        assert_eq!(fixes(OLD, 3 * GB / 2)[1], "MemoryMax=307M");
        // RAM unknown (0): never raised
        assert!(!fixes(OLD, 0).iter().any(|f| f.starts_with("MemoryMax")));
    }
}
