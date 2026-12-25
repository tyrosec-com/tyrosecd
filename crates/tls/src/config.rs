//! Switch and consent for the TLS observer. Default: OFF. Only a person switches it on, per server
//! (`tyrosecd tls enable`); the agent never turns it on by itself, and no central setting does either.
//!
//! Two gates (like the eBPF sensors, `tyrosd_ebpf::policy`): the LOCAL key (`tls-mode.json`) is always needed. Mode `shadow` =
//! local decision alone; mode `auto` = additionally the central policy (`HeartbeatAck.policy`, key `tls`) must say `enabled`
//! with the consent `ack` (and `mail_ack` where mail services run). The central server can always stop it: `disable: true` or
//! `enabled: false` ends the helper and prevents a start even where the local key says `shadow`. A central server that does not
//! know the key `tls` (older version) changes nothing: the local key alone decides, as before.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Version of the notice text. 2 (0.9.21): findings can go to the central server as trial hits (source address and path of the request).
/// A confirmation given under version 1 ("nothing is sent") does not cover that: it still allows the observer to run and count, but
/// findings leave the host only after the notice of version 2 was confirmed locally (`tyrosecd tls enable --yes`) AND centrally.
pub const TEXT_VERSION: u32 = 2;
/// the first version of the text that allows findings to be sent
pub const SEND_TEXT_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Mode {
    /// `off`, `shadow` (local decision) or `auto` (only together with the central policy); judged, counted, never reported as an alert
    pub mode: String,
    pub since: i64,
    /// version of the notice text the person confirmed
    pub text_version: u32,
    /// the person confirmed the e-mail hint (mail services seen on this server)
    pub mail_ack: bool,
    /// also judge path and query (measurement of the overlap with the log rules)
    pub include_uri: bool,
}

impl Default for Mode {
    fn default() -> Self {
        Mode { mode: "off".into(), since: 0, text_version: 0, mail_ack: false, include_uri: false }
    }
}

impl Mode {
    /// the local key allows it (the central gate is checked separately by `gate`)
    pub fn on(&self) -> bool {
        self.mode == "shadow" || self.mode == "auto"
    }
}

/// The `tls` object of the central policy
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Central {
    pub enabled: bool,
    /// the operator confirmed the notice for this server
    pub ack: bool,
    /// the operator confirmed the hint for mail services
    pub mail_ack: bool,
    /// kill switch (also set for the operator switch `TYROSD_SENSORS_DISABLE`): beats a local `shadow`
    pub disable: bool,
    /// version of the notice text the operator confirmed centrally (`ack`); a central server that does not say = 1 (the old text, which
    /// promised that nothing is sent)
    pub ack_version: u32,
}

static CENTRAL: Mutex<Option<Central>> = Mutex::new(None);

/// tests that set the central policy (a process-wide value) take turns
#[cfg(test)]
pub(crate) static TEST_POLICY: Mutex<()> = Mutex::new(());

/// Takes the `tls` object of the central policy of a heartbeat answer. Absent (or not an object) = the central server says
/// nothing about it: the local key alone decides.
pub fn set_central(policy: &serde_json::Value) {
    let c = policy.get("tls").and_then(|v| v.as_object()).map(|o| {
        let b = |k: &str| o.get(k).and_then(|x| x.as_bool()).unwrap_or(false);
        let ver = o.get("ack_version").and_then(|x| x.as_u64()).map(|v| v.min(u32::MAX as u64) as u32).unwrap_or(1);
        Central { enabled: b("enabled"), ack: b("ack"), mail_ack: b("mail_ack"), disable: b("disable"), ack_version: ver }
    });
    if let Ok(mut g) = CENTRAL.lock() {
        *g = c;
    }
}

pub fn central() -> Option<Central> {
    CENTRAL.lock().ok().and_then(|g| g.clone())
}

/// May the helper run now? Pure (tests). `mail` = mail services seen on this server. `Err` = the reason.
pub fn gate(mode: &Mode, central: Option<&Central>, mail: bool) -> Result<(), &'static str> {
    if !mode.on() {
        return Err("local_off");
    }
    if let Some(c) = central {
        if c.disable {
            return Err("central_disabled");
        }
        if !c.enabled {
            return Err("central_off");
        }
    }
    if mode.mode == "auto" {
        let Some(c) = central else { return Err("auto_needs_central_policy") };
        if !c.ack {
            return Err("no_consent");
        }
        if mail && !c.mail_ack && !mode.mail_ack {
            return Err("no_mail_consent");
        }
    }
    Ok(())
}

pub fn mode_path(data_dir: &str) -> PathBuf {
    Path::new(data_dir).join("tls-mode.json")
}

/// the stored switch; anything unreadable is OFF
pub fn read(data_dir: &str) -> Mode {
    if std::env::var("TYROSD_TLS").is_ok_and(|v| v == "0" || v == "off") {
        return Mode::default();
    }
    std::fs::read_to_string(mode_path(data_dir)).ok().and_then(|s| serde_json::from_str::<Mode>(&s).ok()).filter(|m| m.mode == "shadow" || m.mode == "auto" || m.mode == "off").unwrap_or_default()
}

pub fn write(data_dir: &str, m: &Mode) -> std::io::Result<()> {
    let p = mode_path(data_dir);
    let tmp = p.with_extension("tmp");
    write_private(&tmp, &serde_json::to_vec_pretty(m).unwrap_or_default())?;
    std::fs::rename(tmp, p)
}

/// a file only the owner can read (mode 0600 from the first byte on, whatever the umask of the process is)
pub fn write_private(p: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(p)?;
    f.write_all(data)
}

/// Proxies the operator trusts for the client address (`tls-proxies.txt`, one address or `address/bits` per line, `#` starts
/// a comment). Empty by default: not even loopback is believed.
pub fn trusted_proxies(data_dir: &str) -> Vec<String> {
    let Ok(s) = std::fs::read_to_string(Path::new(data_dir).join("tls-proxies.txt")) else { return Vec::new() };
    s.lines().map(|l| l.split('#').next().unwrap_or("").trim().to_string()).filter(|l| !l.is_empty()).take(32).collect()
}

/// Mail or webmail services seen (names only): a soft hint for the person who switches the observer on, not a block
pub fn mail_services(root: &Path) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(root.join("proc")) {
        for e in rd.flatten().take(100_000) {
            if e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()).is_none() {
                continue;
            }
            let Ok(c) = std::fs::read_to_string(e.path().join("comm")) else { continue };
            let c = c.trim();
            if matches!(c, "postfix" | "dovecot" | "exim4" | "exim" | "opensmtpd" | "smtpd" | "sendmail" | "rspamd" | "amavisd" | "opendkim") && !v.iter().any(|x| x == c) {
                v.push(c.to_string());
            }
        }
    }
    for (d, name) in [("etc/roundcube", "roundcube"), ("etc/roundcubemail", "roundcube"), ("usr/share/roundcube", "roundcube"), ("usr/share/roundcubemail", "roundcube"), ("etc/postfix/main.cf", "postfix-config"), ("etc/dovecot/dovecot.conf", "dovecot-config")] {
        if root.join(d).exists() && !v.iter().any(|x| x == name) {
            v.push(name.to_string());
        }
    }
    v.sort();
    v
}

/// The kernel side may only be used with eBPF level A (probe of stage E0, cached per boot)
pub fn precondition(data_dir: &str) -> Result<(), String> {
    let s = std::fs::read_to_string(Path::new(data_dir).join("ebpf-probe.json")).map_err(|_| "no eBPF probe result yet (run `tyrosecd ebpf probe`)".to_string())?;
    let v: serde_json::Value = serde_json::from_str(&s).map_err(|_| "eBPF probe result unreadable".to_string())?;
    let level = v.get("level").and_then(|x| x.as_str()).or_else(|| v.get("ebpf").and_then(|e| e.get("level")).and_then(|x| x.as_str())).unwrap_or("?");
    if level == "A" {
        Ok(())
    } else {
        let why = v.get("reason").and_then(|x| x.as_str()).unwrap_or("?");
        Err(format!("eBPF level {level} ({why}): the TLS observer needs level A"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(mode: &str) -> Mode {
        Mode { mode: mode.into(), ..Default::default() }
    }
    fn c(enabled: bool, ack: bool, mail_ack: bool, disable: bool) -> Central {
        Central { enabled, ack, mail_ack, disable, ack_version: TEXT_VERSION }
    }

    /// local on + central off/disable stops it; `auto` never starts without the central consent; an old central server (no key) = local only
    #[test]
    fn gate_table() {
        // old central server: the key is missing, the local key alone decides (as before)
        assert_eq!(gate(&m("shadow"), None, false), Ok(()));
        assert_eq!(gate(&m("shadow"), None, true), Ok(()));
        assert_eq!(gate(&m("off"), None, false), Err("local_off"));
        assert_eq!(gate(&m("off"), Some(&c(true, true, true, false)), false), Err("local_off"));
        // the central kill switch beats a local `shadow` and `auto`
        assert_eq!(gate(&m("shadow"), Some(&c(true, true, true, true)), false), Err("central_disabled"));
        assert_eq!(gate(&m("shadow"), Some(&c(false, false, false, false)), false), Err("central_off"));
        assert_eq!(gate(&m("auto"), Some(&c(true, true, true, true)), false), Err("central_disabled"));
        assert_eq!(gate(&m("shadow"), Some(&c(true, false, false, false)), true), Ok(()));
        // auto: central policy, consent, mail consent
        assert_eq!(gate(&m("auto"), None, false), Err("auto_needs_central_policy"));
        assert_eq!(gate(&m("auto"), Some(&c(true, false, false, false)), false), Err("no_consent"));
        assert_eq!(gate(&m("auto"), Some(&c(true, true, false, false)), true), Err("no_mail_consent"));
        assert_eq!(gate(&m("auto"), Some(&c(true, true, false, false)), false), Ok(()));
        assert_eq!(gate(&m("auto"), Some(&c(true, true, true, false)), true), Ok(()));
        let mut local_ack = m("auto");
        local_ack.mail_ack = true;
        assert_eq!(gate(&local_ack, Some(&c(true, true, false, false)), true), Ok(()));
    }

    #[test]
    fn central_policy_is_read_leniently() {
        let _g = TEST_POLICY.lock().unwrap_or_else(|e| e.into_inner());
        set_central(&serde_json::json!({"tls": {"enabled": true, "ack": true, "future": 1}}));
        assert_eq!(central(), Some(Central { ack_version: 1, ..c(true, true, false, false) }), "no version = the old text");
        set_central(&serde_json::json!({"tls": {"enabled": false, "disable": true}}));
        assert_eq!(central(), Some(Central { ack_version: 1, ..c(false, false, false, true) }));
        set_central(&serde_json::json!({"tls": {"enabled": true, "ack": true, "ack_version": 2}}));
        assert_eq!(central().map(|x| x.ack_version), Some(2));
        set_central(&serde_json::json!({"tls": "garbage"}));
        assert_eq!(central(), None);
        set_central(&serde_json::json!({"ebpf": {"enabled": true}}));
        assert_eq!(central(), None);
    }

    #[test]
    fn auto_mode_is_read_from_the_file() {
        let d = tempfile::tempdir().unwrap();
        let dd = d.path().to_str().unwrap();
        write(dd, &m("auto")).unwrap();
        if std::env::var("TYROSD_TLS").is_err() {
            assert!(read(dd).on() && read(dd).mode == "auto");
        }
    }

    #[test]
    fn default_is_off_and_garbage_is_off() {
        let d = tempfile::tempdir().unwrap();
        let dd = d.path().to_str().unwrap();
        assert!(!read(dd).on());
        std::fs::write(mode_path(dd), "{broken").unwrap();
        assert!(!read(dd).on());
        std::fs::write(mode_path(dd), r#"{"mode":"live","since":1,"text_version":1,"mail_ack":false,"include_uri":false}"#).unwrap();
        assert!(!read(dd).on(), "only off and shadow exist");
        write(dd, &Mode { mode: "shadow".into(), since: 5, text_version: 1, mail_ack: true, include_uri: false }).unwrap();
        assert!(read(dd).on());
    }

    #[test]
    fn state_files_are_private_and_the_proxy_list_is_read() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let dd = d.path().to_str().unwrap();
        write(dd, &Mode { mode: "shadow".into(), ..Default::default() }).unwrap();
        assert_eq!(std::fs::metadata(mode_path(dd)).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(trusted_proxies(dd).is_empty());
        std::fs::write(d.path().join("tls-proxies.txt"), "# our load balancer\n10.1.0.0/16  # lb\n\n::1\n").unwrap();
        assert_eq!(trusted_proxies(dd), vec!["10.1.0.0/16", "::1"]);
    }

    #[test]
    fn mail_hint_detects_services() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("proc/42");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("comm"), "dovecot\n").unwrap();
        std::fs::create_dir_all(d.path().join("etc/roundcube")).unwrap();
        let m = mail_services(d.path());
        assert_eq!(m, vec!["dovecot", "roundcube"]);
        assert!(mail_services(tempfile::tempdir().unwrap().path()).is_empty());
    }

    #[test]
    fn precondition_needs_level_a() {
        let d = tempfile::tempdir().unwrap();
        let dd = d.path().to_str().unwrap();
        assert!(precondition(dd).is_err());
        std::fs::write(d.path().join("ebpf-probe.json"), r#"{"level":"B","reason":"no_btf"}"#).unwrap();
        assert!(precondition(dd).unwrap_err().contains("level B"));
        std::fs::write(d.path().join("ebpf-probe.json"), r#"{"level":"A","reason":"ok"}"#).unwrap();
        assert!(precondition(dd).is_ok());
    }
}
