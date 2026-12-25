//! The systemd drop-in that lets the sensor helper use `bpf(2)` and `perf_event_open(2)` (stage E1).
//!
//! The service unit filters system calls (`@system-service`), which contains neither of the two (measured in the spike
//! on Ubuntu 24.04 / Debian 12: without them the first map cannot even be created). The unit is NOT changed for
//! everybody: the drop-in is written only when root types `tyrosecd ebpf enable` on that server (the local key of the
//! measure) and removed again by `tyrosecd ebpf disable`. `SystemCallFilter=` in a drop-in ADDS to the list.
//! `CAP_SYS_ADMIN` is already in the unit and stays necessary (kernel probes/tracepoints through `perf_event_open`).

use std::path::PathBuf;

pub const DROPIN_NAME: &str = "ebpf.conf";
const DIR: &str = "/etc/systemd/system/tyrosecd.service.d";
const UNIT: &str = "/etc/systemd/system/tyrosecd.service";

pub const CONTENT: &str = "# Written by \"tyrosecd ebpf enable\" (root, local). Removed by \"tyrosecd ebpf disable\".\n\
# Allows the optional kernel sensors (eBPF) to load programs; nothing else of the unit hardening is changed.\n\
[Service]\n\
SystemCallFilter=bpf perf_event_open\n\
LimitMEMLOCK=64M\n";

fn path(root: &str) -> PathBuf {
    PathBuf::from(format!("{root}{DIR}")).join(DROPIN_NAME)
}

/// The unit files systemd looks at for the service (a drop-in in `/etc/systemd/system/tyrosecd.service.d` applies to all of them)
const UNIT_VENDOR: [&str; 2] = ["/usr/lib/systemd/system/tyrosecd.service", "/lib/systemd/system/tyrosecd.service"];

/// How the unit of the service is installed
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum UnitKind {
    /// a plain file in /etc/systemd/system (the install script)
    File,
    /// a link in /etc/systemd/system to a unit file (`systemctl link`, configuration management)
    Link,
    /// a unit file under /usr/lib/systemd/system or /lib/systemd/system (a package)
    Vendor,
}

impl UnitKind {
    pub fn text(self) -> &'static str {
        match self {
            UnitKind::File => "unit file in /etc/systemd/system",
            UnitKind::Link => "unit linked into /etc/systemd/system",
            UnitKind::Vendor => "unit from /usr/lib/systemd/system",
        }
    }
}

/// How the service is installed as a systemd unit, `None` = not (manual start, container, init other than systemd, masked unit)
pub fn unit_kind(root: &str) -> Option<UnitKind> {
    let etc = format!("{root}{UNIT}");
    if let Ok(m) = std::fs::symlink_metadata(&etc) {
        if m.is_file() {
            return Some(UnitKind::File);
        }
        // a link must lead to a unit file (a link to /dev/null masks the unit)
        return std::fs::metadata(&etc).ok().filter(|t| t.is_file()).map(|_| UnitKind::Link);
    }
    UNIT_VENDOR.iter().any(|v| std::fs::metadata(format!("{root}{v}")).is_ok_and(|m| m.is_file())).then_some(UnitKind::Vendor)
}

/// Is the service installed as a systemd unit (not a manual start, container, init other than systemd)?
pub fn has_unit(root: &str) -> bool {
    unit_kind(root).is_some()
}

/// Shown BEFORE the person confirms `tyrosecd tls enable --yes`: what the drop-in does to the service unit
pub const NOTICE: &str = "- If the agent runs as a systemd service, this command also writes a drop-in\n\
                   (/etc/systemd/system/tyrosecd.service.d/ebpf.conf) that widens the rights of the WHOLE agent service:\n\
                   SystemCallFilter=bpf perf_event_open (the unit filters these calls otherwise) and LimitMEMLOCK=64M. It takes\n\
                   effect after systemctl daemon-reload && systemctl restart tyrosecd. `tyrosecd tls disable` removes it again\n\
                   (it stays while the eBPF sensors are enabled: tyrosecd ebpf disable).";

pub fn present(root: &str) -> bool {
    path(root).is_file()
}

/// When the drop-in was written (unix seconds); `None` = there is none. A service process that started BEFORE this moment runs without
/// it (systemd reads drop-ins at `daemon-reload` and applies them at the next start).
pub fn written_secs(root: &str) -> Option<i64> {
    let t = std::fs::metadata(path(root)).ok()?.modified().ok()?;
    t.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs() as i64)
}

/// Is this process the systemd service (not a hand start, a container or a lab run)? The unit exists AND systemd started us.
pub fn runs_under_systemd(root: &str) -> bool {
    has_unit(root) && std::env::var_os("INVOCATION_ID").is_some()
}

/// Result: `Ok(true)` = written now (restart needed), `Ok(false)` = already there or no systemd unit. Written to disk before it is
/// renamed into place (a crash leaves the old state or the whole file, never an empty one).
pub fn install(root: &str) -> std::io::Result<bool> {
    if !has_unit(root) || present(root) {
        return Ok(false);
    }
    let p = path(root);
    let dir = p.parent().unwrap();
    std::fs::create_dir_all(dir)?;
    let tmp = p.with_extension("conf.tmp");
    // not through a link that may lie in the way
    let _ = std::fs::remove_file(&tmp);
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(CONTENT.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &p)?;
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(true)
}

/// `Ok(true)` = removed
pub fn remove(root: &str) -> std::io::Result<bool> {
    let p = path(root);
    if !p.is_file() {
        return Ok(false);
    }
    std::fs::remove_file(&p)?;
    let _ = std::fs::remove_dir(p.parent().unwrap()); // only when empty
    Ok(true)
}

/// What `tyrosecd tls disable` did with the drop-in
#[derive(Debug, PartialEq, Eq)]
pub enum Left {
    /// there was none
    Nothing,
    Removed,
    /// kept: the eBPF sensors (local key) still need it
    Kept,
}

/// `tyrosecd tls disable`: the drop-in goes with the observer unless the local eBPF key still needs it
pub fn remove_unless_needed(root: &str, ebpf_key_set: bool) -> std::io::Result<Left> {
    if !present(root) {
        return Ok(Left::Nothing);
    }
    if ebpf_key_set {
        return Ok(Left::Kept);
    }
    Ok(if remove(root)? { Left::Removed } else { Left::Nothing })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_remove_and_no_unit() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().to_str().unwrap();
        assert!(!has_unit(r));
        assert!(!install(r).unwrap(), "no unit, nothing written");
        std::fs::create_dir_all(d.path().join("etc/systemd/system")).unwrap();
        std::fs::write(d.path().join("etc/systemd/system/tyrosecd.service"), "[Service]\n").unwrap();
        assert!(written_secs(r).is_none());
        assert!(install(r).unwrap());
        assert!(present(r));
        let w = written_secs(r).unwrap();
        assert!((w - std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64).abs() < 5, "just written");
        assert!(!install(r).unwrap(), "second time: already there");
        let c = std::fs::read_to_string(path(r)).unwrap();
        assert!(c.contains("SystemCallFilter=bpf perf_event_open") && c.contains("[Service]"));
        assert!(remove(r).unwrap());
        assert!(!present(r));
        assert!(!remove(r).unwrap());
    }

    fn root_with(unit: impl Fn(&std::path::Path)) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("etc/systemd/system")).unwrap();
        std::fs::create_dir_all(d.path().join("usr/lib/systemd/system")).unwrap();
        unit(d.path());
        d
    }

    #[test]
    fn linked_and_vendor_units_are_found_masked_is_not() {
        let link = root_with(|r| {
            std::fs::write(r.join("usr/lib/systemd/system/real.service"), "[Service]\n").unwrap();
            std::os::unix::fs::symlink("../../../usr/lib/systemd/system/real.service", r.join("etc/systemd/system/tyrosecd.service")).unwrap();
        });
        assert_eq!(unit_kind(link.path().to_str().unwrap()), Some(UnitKind::Link));
        let vendor = root_with(|r| std::fs::write(r.join("usr/lib/systemd/system/tyrosecd.service"), "[Service]\n").unwrap());
        let r = vendor.path().to_str().unwrap();
        assert_eq!(unit_kind(r), Some(UnitKind::Vendor));
        assert!(install(r).unwrap(), "the drop-in belongs in /etc also for a packaged unit");
        let masked = root_with(|r| std::os::unix::fs::symlink("/dev/null", r.join("etc/systemd/system/tyrosecd.service")).unwrap());
        assert_eq!(unit_kind(masked.path().to_str().unwrap()), None);
        assert!(!install(masked.path().to_str().unwrap()).unwrap());
        let plain = root_with(|r| std::fs::write(r.join("etc/systemd/system/tyrosecd.service"), "[Service]\n").unwrap());
        assert_eq!(unit_kind(plain.path().to_str().unwrap()), Some(UnitKind::File));
    }

    #[test]
    fn install_leaves_no_temp_file_and_ignores_a_planted_link() {
        let d = root_with(|r| std::fs::write(r.join("etc/systemd/system/tyrosecd.service"), "[Service]\n").unwrap());
        let r = d.path().to_str().unwrap();
        let dir = d.path().join("etc/systemd/system/tyrosecd.service.d");
        std::fs::create_dir_all(&dir).unwrap();
        let victim = d.path().join("victim");
        std::fs::write(&victim, "keep").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("ebpf.conf.tmp")).unwrap();
        assert!(install(r).unwrap());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep", "the link was not followed");
        assert!(!dir.join("ebpf.conf.tmp").exists());
        assert!(std::fs::read_to_string(dir.join("ebpf.conf")).unwrap().contains("LimitMEMLOCK=64M"));
    }

    #[test]
    fn tls_disable_removes_the_dropin_unless_the_ebpf_key_needs_it() {
        let d = root_with(|r| std::fs::write(r.join("etc/systemd/system/tyrosecd.service"), "[Service]\n").unwrap());
        let r = d.path().to_str().unwrap();
        assert_eq!(remove_unless_needed(r, false).unwrap(), Left::Nothing);
        install(r).unwrap();
        assert_eq!(remove_unless_needed(r, true).unwrap(), Left::Kept);
        assert!(present(r));
        assert_eq!(remove_unless_needed(r, false).unwrap(), Left::Removed);
        assert!(!present(r));
    }

    /// F1-1: the notice that comes before `--yes` names what the drop-in widens
    #[test]
    fn the_notice_names_the_widened_rights() {
        for w in ["SystemCallFilter=bpf perf_event_open", "LimitMEMLOCK=64M", "ebpf.conf", "tyrosecd tls disable", "WHOLE agent service"] {
            assert!(NOTICE.contains(w), "{w}");
        }
        assert!(CONTENT.contains("SystemCallFilter=bpf perf_event_open") && CONTENT.contains("LimitMEMLOCK=64M"), "notice and file say the same");
    }
}
