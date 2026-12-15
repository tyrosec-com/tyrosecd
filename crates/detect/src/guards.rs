//! One list of guard software (logging, audit, firewall, antivirus, IDS, EDR) for three consumers (A6, 10.12.2026):
//! 1. the effect check `system::security_services` (is the service still running?),
//! 2. the command detection `behavior::impairment` / `impairment_target` (stop, disable, mask, kill),
//! 3. the product names of `behavior::security_discovery`.
//!
//! Static data only – no file access, no configuration. Names marked `legacy` were part of the old hand-written
//! regexes; they keep the loose matching of the old regex. New names use a stricter pattern (no shell separator
//! between the command and the name: `systemctl stop app && iptables-restore` is no attack on iptables).
//! Names of commercial products (EDR) come from vendor documentation / knowledge and are NOT verified in the lab:
//! a wrong name can only cause silence (a service that never runs never "disappears"), never a false alarm.

use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    High,
    Medium,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Log,
    Audit,
    Firewall,
    Av,
    Ids,
    Edr,
    Mac,
    Scanner,
    /// the agent itself (own self protection reports it; never part of the effect check)
    Own,
}

pub struct Guard {
    /// name in the report (`Security service stopped: <id>`); identical to the old names for the first 12
    pub id: &'static str,
    /// systemd units (without `.service`; instances like `clamd@scan`) – a guard runs if ANY of them is active
    pub units: &'static [&'static str],
    /// process names (comm, truncated to 15 characters by the kernel): fallback without systemd, counter check, `kill`
    pub procs: &'static [&'static str],
    /// further names accepted in stop/disable commands
    pub names: &'static [&'static str],
    pub tier: Tier,
    pub class: Class,
    /// part of the effect check (the agent itself is not)
    pub watch: bool,
    /// the process is a script (python …): the process list also looks at the command line
    pub script: bool,
    /// name was part of the old regex of the command detection (loose matching kept)
    pub legacy: bool,
    /// tokens for the discovery of security software that the old product list did not contain
    pub disc: &'static [&'static str],
}

const fn g(id: &'static str, units: &'static [&'static str], procs: &'static [&'static str], tier: Tier, class: Class) -> Guard {
    Guard { id, units, procs, names: &[], tier, class, watch: true, script: false, legacy: false, disc: &[] }
}

use Class::*;
use Tier::*;

pub static GUARDS: &[Guard] = &[
    Guard { legacy: true, ..g("auditd", &["auditd"], &["auditd"], High, Audit) },
    Guard { legacy: true, names: &["syslog"], ..g("rsyslog", &["rsyslog"], &["rsyslogd"], High, Log) },
    Guard { legacy: true, ..g("syslog-ng", &["syslog-ng"], &["syslog-ng"], High, Log) },
    Guard { legacy: true, ..g("systemd-journald", &["systemd-journald"], &["systemd-journald", "journald"], High, Log) },
    Guard { legacy: true, script: true, ..g("fail2ban", &["fail2ban"], &["fail2ban-server"], High, Ids) },
    Guard { legacy: true, ..g("crowdsec", &["crowdsec"], &["crowdsec"], High, Ids) },
    Guard { legacy: true, ..g("crowdsec-firewall-bouncer", &["crowdsec-firewall-bouncer"], &["crowdsec-firewall-bouncer"], High, Firewall) },
    Guard { legacy: true, script: true, ..g("firewalld", &["firewalld"], &["firewalld"], High, Firewall) },
    Guard { legacy: true, ..g("ufw", &["ufw"], &[], High, Firewall) },
    Guard { legacy: true, ..g("nftables", &["nftables"], &[], High, Firewall) },
    Guard { legacy: true, ..g("netfilter-persistent", &["netfilter-persistent"], &[], High, Firewall) },
    g("iptables", &["iptables", "ip6tables"], &[], High, Firewall),
    Guard { script: true, ..g("csf", &["csf", "lfd"], &["lfd"], High, Firewall) },
    Guard { legacy: true, ..g("apparmor", &["apparmor"], &[], High, Mac) },
    Guard { legacy: true, ..g("clamav-daemon", &["clamav-daemon", "clamd@scan", "clamd"], &["clamd"], High, Av) },
    Guard { disc: &["freshclam"], ..g("clamav-freshclam", &["clamav-freshclam", "freshclam"], &["freshclam"], Medium, Av) },
    Guard { legacy: true, ..g("wazuh-agent", &["wazuh-agent"], &["wazuh-agentd"], High, Ids) },
    g("ossec", &["ossec", "ossec-hids"], &["ossec-agentd"], High, Ids),
    Guard { legacy: true, ..g("osqueryd", &["osqueryd"], &["osqueryd"], High, Ids) },
    Guard { legacy: true, ..g("falco", &["falco", "falco-modern-bpf", "falco-bpf", "falco-kmod"], &["falco"], High, Ids) },
    Guard { disc: &["tetragon"], ..g("tetragon", &["tetragon"], &["tetragon"], High, Ids) },
    g("filebeat", &["filebeat"], &["filebeat"], Medium, Log),
    g("auditbeat", &["auditbeat"], &["auditbeat"], High, Audit),
    g("elastic-agent", &["elastic-agent"], &["elastic-agent"], High, Edr),
    g("falcon-sensor", &["falcon-sensor"], &["falcond", "falcon-sensor"], High, Edr),
    g("sentinelone", &["sentinelone"], &["s1-agent", "sentinelone"], High, Edr),
    g("mdatp", &["mdatp"], &["wdavdaemon", "mdatp"], High, Edr),
    g("cbagentd", &["cbagentd"], &["cbagentd"], High, Edr),
    Guard { disc: &["ds_agent"], ..g("ds_agent", &["ds_agent"], &["ds_agent"], High, Edr) },
    g("qualys-cloud-agent", &["qualys-cloud-agent"], &["qualys-cloud-a"], Medium, Scanner),
    Guard { disc: &["nessus"], ..g("nessusagent", &["nessusagent"], &["nessusagent"], Medium, Scanner) },
    g("imunify360", &["imunify360", "imunify-agent"], &["imunify360-age"], High, Edr),
    // the agent itself: stopping it is a command to detect (own self protection reports the effect separately)
    Guard { legacy: true, watch: false, ..g("tyrosecd", &["tyrosecd"], &["tyrosecd"], High, Own) },
];

/// Regex fragments for names with a free suffix (wazuh-agent, wazuh-agentd, ossec-hids, …) – only in kill and target
const WILD: &[&str] = &[r"wazuh\S*", r"ossec\S*"];

pub fn find(id: &str) -> Option<&'static Guard> {
    GUARDS.iter().find(|g| g.id == id)
}

/// Unit stem without instance (`clamd@scan` → `clamd`)
fn stem(u: &str) -> &str {
    u.split('@').next().unwrap_or(u)
}

/// Units for `systemctl is-active`: (`name.service`, id) – only the watched guards, in a fixed order
pub fn watch_units() -> &'static [(String, &'static str)] {
    static U: OnceLock<Vec<(String, &'static str)>> = OnceLock::new();
    U.get_or_init(|| GUARDS.iter().filter(|g| g.watch).flat_map(|g| g.units.iter().map(move |u| (format!("{u}.service"), g.id))).collect())
}

/// `a|b|c`, escaped, duplicates removed, longest first (so `fail2ban-server` wins over `fail2ban`)
fn alt<'a>(it: impl Iterator<Item = &'a str>) -> String {
    let mut v: Vec<&str> = it.collect::<HashSet<_>>().into_iter().collect();
    v.sort_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
    v.iter().map(|s| regex::escape(s)).collect::<Vec<_>>().join("|")
}

fn names(legacy: bool) -> impl Iterator<Item = &'static str> {
    GUARDS.iter().filter(move |g| g.legacy == legacy).flat_map(|g| g.units.iter().map(|u| stem(u)).chain(g.names.iter().copied()))
}

fn all_names() -> impl Iterator<Item = &'static str> {
    GUARDS.iter().flat_map(|g| g.units.iter().map(|u| stem(u)).chain(g.names.iter().copied()))
}

fn compile(cell: &'static OnceLock<Regex>, build: impl FnOnce() -> String) -> &'static Regex {
    cell.get_or_init(|| Regex::new(&build()).expect("guards regex"))
}

/// `systemctl|service … stop|disable|mask|kill <name>` for names of the old list (loose, as before)
pub fn svc_loose() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    compile(&R, || {
        format!(r"\b(systemctl|service)\s+(\S+\s+)*?(stop|disable|mask|kill)\s+(\S+\s+)*?({})(\.service)?\b", alt(names(true)))
    })
}

/// the same for names added later: no shell separator between the command and the name
pub fn svc_strict() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    compile(&R, || {
        format!(r"\b(systemctl|service)\s+([^\s;&|]+\s+)*?(stop|disable|mask|kill)\s+([^\s;&|]+\s+)*?({})(\.service)?\b", alt(names(false)))
    })
}

/// older init styles: `service X stop`, `rc-service X stop`, `/etc/init.d/X stop`
pub fn init_stop() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    compile(&R, || format!(r"(\bservice\s+|\brc-service\s+|/init\.d/)({})(\.service)?\s+stop\b", alt(all_names())))
}

/// OpenRC: `rc-update del X`
pub fn rc_del() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    compile(&R, || format!(r"\brc-update\s+(del|delete)\s+([^\s;&|]+\s+)*?({})\b", alt(all_names())))
}

/// `killall|pkill|kill $(pidof …) <process>`
pub fn kill() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    compile(&R, || {
        let procs = GUARDS.iter().flat_map(|g| g.procs.iter().copied());
        format!(
            r#"(?i)(^|[\s;&|(/])((killall|pkill)\s+((-s\s+\S+|--signal[= ]\S+|-\S+)\s+)*|kill\s+((-s\s+\S+|-\S+)\s+)*(\$\(|`)\s*(pidof|pgrep)\s+(-\S+\s+)*)['\x22]?({}|{})\b"#,
            WILD.join("|"),
            alt(procs)
        )
    })
}

/// The name of the service a command is aimed at (key of the report)
pub fn target() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    compile(&R, || {
        let procs = GUARDS.iter().flat_map(|g| g.procs.iter().copied());
        format!(r"\b({}|{})\b", WILD.join("|"), alt(all_names().chain(procs)))
    })
}

/// Tokens of security products for the discovery check (in addition to the fixed list in `behavior.rs`)
pub fn discovery_extra() -> &'static [&'static str] {
    static D: OnceLock<Vec<&'static str>> = OnceLock::new();
    D.get_or_init(|| GUARDS.iter().flat_map(|g| g.disc.iter().copied()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_consistent() {
        let mut ids = HashSet::new();
        let name_ok = Regex::new(r"^[a-z0-9@_.\-]+$").unwrap();
        let mut units = HashSet::new();
        for g in GUARDS {
            assert!(ids.insert(g.id), "duplicate id {}", g.id);
            assert!(!g.units.is_empty());
            for n in g.units.iter().chain(g.procs).chain(g.names).chain(g.disc) {
                assert!(name_ok.is_match(n), "{n}");
            }
            for u in g.units {
                assert!(units.insert(*u), "unit {u} listed twice");
            }
            assert!(!g.watch || g.class != Own);
        }
        // regexes compile
        for r in [svc_loose(), svc_strict(), init_stop(), rc_del(), kill(), target()] {
            assert!(!r.as_str().is_empty());
        }
        assert_eq!(watch_units().len(), GUARDS.iter().filter(|g| g.watch).map(|g| g.units.len()).sum::<usize>());
        assert!(watch_units().iter().all(|(u, _)| u.ends_with(".service")));
        assert!(find("clamav-daemon").is_some_and(|g| g.units.contains(&"clamd@scan")));
        assert!(find("tyrosecd").is_some_and(|g| !g.watch), "own agent stays out of the effect check");
    }

    #[test]
    fn twelve_known_services_keep_their_names() {
        for id in ["auditd", "rsyslog", "syslog-ng", "fail2ban", "firewalld", "crowdsec", "crowdsec-firewall-bouncer", "ufw", "apparmor", "clamav-daemon", "wazuh-agent", "falco"] {
            let g = find(id).unwrap_or_else(|| panic!("{id}"));
            assert!(g.watch && g.tier == High, "{id}");
        }
        for id in ["clamav-freshclam", "filebeat", "qualys-cloud-agent", "nessusagent"] {
            assert_eq!(find(id).unwrap().tier, Medium, "{id}");
        }
    }
}
