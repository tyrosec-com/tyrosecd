//! Who may switch the eBPF sensors on. They are OFF by default and only run when ALL of these hold (plan 2.4/2.8):
//!
//! 1. no hard switch is set: environment `TYROSD_EBPF=0`, file `<data_dir>/ebpf.disable`
//! 2. the local key allows it (`<data_dir>/ebpf.json`, written by `tyrosecd ebpf enable`): `auto` = only together
//!    with the central policy, `on` = local decision alone (labs, own servers); missing or `off` = never
//! 3. for `auto`: the central policy (`HeartbeatAck.policy`, key `ebpf`) says `enabled` for this server; `"disable": true`
//!    there switches the sensors off even for a local `on` (a fleet that must be switchable centrally uses `auto`; a local
//!    `on` is for labs and canary servers)
//! 4. the capability probe (stage E0) says level A
//! 5. the sensor was not switched off automatically before on this kernel (`<data_dir>/ebpf-off.json`)
//!
//! The sensor helper then adds the self test (a marked program must be seen) as the last gate.
//! Nothing here reads or sends anything secret; the central policy only ever carries names and numbers.

use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Mutex;

pub const LOCAL_FILE: &str = "ebpf.json";
pub const DISABLE_FILE: &str = "ebpf.disable";
pub const OFF_FILE: &str = "ebpf-off.json";

/// Sensors a server can switch on (groups of the kernel side); `exec` is the only one a plain `on` starts
pub const KNOWN: [&str; 4] = ["exec", "net", "udp", "integrity"];

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Local {
    /// `off` (default) | `auto` | `on`
    #[serde(default)]
    pub ebpf: String,
    /// groups allowed on this server (empty = `exec`)
    #[serde(default)]
    pub sensors: Vec<String>,
    /// `shadow` (default) | `live` (kernel data may fill gaps of the process table, stage E2.1)
    #[serde(default)]
    pub run: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Central {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub sensors: Vec<String>,
    /// `shadow` | `live`
    #[serde(default)]
    pub mode: String,
    /// kill switch of the central server: switches the sensors off even where the local key says `on` (L3)
    #[serde(default)]
    pub disable: bool,
}

static CENTRAL: Mutex<Option<Central>> = Mutex::new(None);

/// Takes the `ebpf` object of the central policy of a heartbeat answer (called by the agent). Absent = not enabled.
pub fn set_central(policy: &serde_json::Value) {
    let c = policy.get("ebpf").and_then(|v| serde_json::from_value::<Central>(v.clone()).ok());
    if let Ok(mut g) = CENTRAL.lock() {
        *g = c;
    }
}

fn central() -> Option<Central> {
    CENTRAL.lock().ok().and_then(|g| g.clone())
}

pub fn read_local(data_dir: &str) -> Local {
    std::fs::read_to_string(Path::new(data_dir).join(LOCAL_FILE)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

pub fn write_local(data_dir: &str, l: &Local) -> std::io::Result<()> {
    let p = Path::new(data_dir).join(LOCAL_FILE);
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(l).unwrap_or_default())?;
    // owner only (0.9.20 review N3); the data folder is 0700 root anyway
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(tmp, p)
}

/// Last automatic switch-off (reason, time, kernel); `None` = never
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct AutoOff {
    pub reason: String,
    pub at: i64,
    pub kernel: String,
}

pub fn read_auto_off(data_dir: &str) -> Option<AutoOff> {
    std::fs::read_to_string(Path::new(data_dir).join(OFF_FILE)).ok().and_then(|s| serde_json::from_str(&s).ok())
}

/// `false` when the file could not be written
pub fn write_auto_off(data_dir: &str, a: &AutoOff) -> bool {
    let p = Path::new(data_dir).join(OFF_FILE);
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec(a).unwrap_or_default()).is_ok() && std::fs::rename(tmp, p).is_ok()
}

pub fn clear_auto_off(data_dir: &str) {
    let _ = std::fs::remove_file(Path::new(data_dir).join(OFF_FILE));
}

/// What should run now
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Decision {
    pub run: bool,
    pub sensors: Vec<String>,
    pub live: bool,
    /// why not (empty when `run`)
    pub why_not: String,
}

fn no(why: &str) -> Decision {
    Decision { why_not: why.into(), ..Default::default() }
}

/// Pure decision (tests): `level` = result of the probe (`A`..`D`, empty = not probed yet), `kernel` = running kernel
#[allow(clippy::too_many_arguments)]
pub fn decide(
    env_off: bool,
    disable_file: bool,
    local: &Local,
    central: Option<&Central>,
    level: &str,
    kernel: &str,
    auto_off: Option<&AutoOff>,
) -> Decision {
    if env_off {
        return no("env_off");
    }
    if disable_file {
        return no("disable_file");
    }
    let on = match local.ebpf.as_str() {
        "on" => true,
        "auto" => false,
        _ => return no("local_off"),
    };
    if central.is_some_and(|c| c.disable) {
        return no("central_disabled");
    }
    if !on && !central.is_some_and(|c| c.enabled) {
        return no("not_enabled_centrally");
    }
    if level.is_empty() {
        return no("probe_pending");
    }
    if level != "A" {
        return no("level_not_a");
    }
    if let Some(a) = auto_off {
        if a.kernel == kernel {
            return no("auto_off");
        }
    }
    // groups: local list (default exec) limited by the central list when the central policy decides
    let local_s: Vec<String> = if local.sensors.is_empty() { vec!["exec".into()] } else { local.sensors.clone() };
    let mut sensors: Vec<String> = local_s.into_iter().filter(|s| KNOWN.contains(&s.as_str())).collect();
    if !on {
        if let Some(c) = central {
            if !c.sensors.is_empty() {
                sensors.retain(|s| c.sensors.contains(s));
            }
        }
    }
    sensors.sort();
    sensors.dedup();
    if sensors.is_empty() {
        return no("no_sensor_selected");
    }
    // live needs the local key `live` AND (central mode live OR local `on`)
    let live = local.run == "live" && (on || central.is_some_and(|c| c.mode == "live"));
    Decision { run: true, sensors, live, why_not: String::new() }
}

/// Reads the real switches and decides
pub fn current(data_dir: &str, level: &str, kernel: &str) -> Decision {
    let env_off = std::env::var("TYROSD_EBPF").is_ok_and(|v| v == "0");
    let disable_file = Path::new(data_dir).join(DISABLE_FILE).exists();
    let local = read_local(data_dir);
    let central = central();
    decide(env_off, disable_file, &local, central.as_ref(), level, kernel, read_auto_off(data_dir).as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn l(m: &str) -> Local {
        Local { ebpf: m.into(), ..Default::default() }
    }
    fn c(en: bool) -> Central {
        Central { enabled: en, ..Default::default() }
    }

    #[test]
    fn default_is_off() {
        assert_eq!(decide(false, false, &Local::default(), Some(&c(true)), "A", "6.8", None).why_not, "local_off");
        assert_eq!(decide(false, false, &l("off"), Some(&c(true)), "A", "6.8", None).why_not, "local_off");
    }

    /// L3: the central kill switch also beats a local `on`
    #[test]
    fn central_disable_beats_a_local_on() {
        let off = Central { enabled: true, disable: true, ..Default::default() };
        assert_eq!(decide(false, false, &l("on"), Some(&off), "A", "6.8", None).why_not, "central_disabled");
        assert_eq!(decide(false, false, &l("auto"), Some(&off), "A", "6.8", None).why_not, "central_disabled");
        assert!(decide(false, false, &l("on"), Some(&c(false)), "A", "6.8", None).run, "no statement of the server: local on stays on");
    }

    #[test]
    fn auto_needs_the_central_policy() {
        assert_eq!(decide(false, false, &l("auto"), None, "A", "6.8", None).why_not, "not_enabled_centrally");
        assert_eq!(decide(false, false, &l("auto"), Some(&c(false)), "A", "6.8", None).why_not, "not_enabled_centrally");
        let d = decide(false, false, &l("auto"), Some(&c(true)), "A", "6.8", None);
        assert!(d.run && d.sensors == ["exec"] && !d.live);
    }

    #[test]
    fn on_works_locally_but_never_against_a_hard_switch() {
        assert!(decide(false, false, &l("on"), None, "A", "6.8", None).run);
        assert_eq!(decide(true, false, &l("on"), None, "A", "6.8", None).why_not, "env_off");
        assert_eq!(decide(false, true, &l("on"), Some(&c(true)), "A", "6.8", None).why_not, "disable_file");
    }

    #[test]
    fn needs_level_a_and_a_probe() {
        for lv in ["B", "C", "D"] {
            assert_eq!(decide(false, false, &l("on"), None, lv, "6.8", None).why_not, "level_not_a");
        }
        assert_eq!(decide(false, false, &l("on"), None, "", "6.8", None).why_not, "probe_pending");
    }

    #[test]
    fn auto_off_holds_until_the_kernel_changes() {
        let a = AutoOff { reason: "loss".into(), at: 1, kernel: "6.8".into() };
        assert_eq!(decide(false, false, &l("on"), None, "A", "6.8", Some(&a)).why_not, "auto_off");
        assert!(decide(false, false, &l("on"), None, "A", "6.9", Some(&a)).run);
    }

    #[test]
    fn sensor_lists_are_intersected_and_unknown_names_dropped() {
        let loc = Local { ebpf: "auto".into(), sensors: vec!["exec".into(), "net".into(), "evil".into()], run: "live".into() };
        let cen = Central { enabled: true, sensors: vec!["net".into()], mode: "shadow".into(), ..Default::default() };
        let d = decide(false, false, &loc, Some(&cen), "A", "6.8", None);
        assert_eq!(d.sensors, ["net"]);
        assert!(!d.live, "live needs the central mode as well");
        let cen2 = Central { mode: "live".into(), ..cen };
        assert!(decide(false, false, &loc, Some(&cen2), "A", "6.8", None).live);
        // local `on` ignores the central list
        let loc_on = Local { ebpf: "on".into(), sensors: vec!["exec".into(), "udp".into()], run: String::new() };
        assert_eq!(decide(false, false, &loc_on, Some(&cen2), "A", "6.8", None).sensors, ["exec", "udp"]);
        let only_unknown = Local { ebpf: "on".into(), sensors: vec!["evil".into()], run: String::new() };
        assert_eq!(decide(false, false, &only_unknown, None, "A", "6.8", None).why_not, "no_sensor_selected");
    }

    #[test]
    fn central_policy_parsing_is_tolerant() {
        set_central(&serde_json::json!({"ebpf": {"enabled": true, "sensors": ["exec"], "mode": "shadow", "future": 1}}));
        assert!(central().unwrap().enabled);
        set_central(&serde_json::json!({"exec_guard": "off"}));
        assert!(central().is_none());
        set_central(&serde_json::json!({"ebpf": "garbage"}));
        assert!(central().is_none());
    }

    #[test]
    fn local_file_roundtrip_and_garbage() {
        let d = tempfile::tempdir().unwrap();
        let dd = d.path().to_str().unwrap();
        assert_eq!(read_local(dd), Local::default());
        let x = Local { ebpf: "auto".into(), sensors: vec!["exec".into()], run: "shadow".into() };
        write_local(dd, &x).unwrap();
        assert_eq!(read_local(dd), x);
        std::fs::write(d.path().join(LOCAL_FILE), b"{oops").unwrap();
        assert_eq!(read_local(dd), Local::default());
        write_auto_off(dd, &AutoOff { reason: "r".into(), at: 5, kernel: "k".into() });
        assert_eq!(read_auto_off(dd).unwrap().reason, "r");
        clear_auto_off(dd);
        assert!(read_auto_off(dd).is_none());
    }
}
