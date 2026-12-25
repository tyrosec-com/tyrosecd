//! Passive checks (stage E0): only reading files, nothing is loaded, mounted or switched on.
//!
//! Every function takes a `root` ("/" in production) so that tests can use a file system dummy for /sys, /proc and /boot.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;

/// What the passive reading found (`None`/empty = not readable, never an error).
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Passive {
    pub kernel: String,
    pub arch: String,
    pub boot_id: String,
    /// `/sys/kernel/btf/vmlinux` readable and not empty
    pub btf_vmlinux: bool,
    /// kernel configuration found (`config.gz` or `/boot/config-<release>`): where it came from
    pub config_source: String,
    /// `CONFIG_*` options that are set (y or m) – only the ones that matter here
    pub config_set: BTreeSet<String>,
    pub unpriv_bpf_disabled: Option<i64>,
    pub bpf_jit_enable: Option<i64>,
    pub perf_event_paranoid: Option<i64>,
    /// none | integrity | confidentiality (empty = no lockdown file)
    pub lockdown: String,
    /// tracefs/debugfs tracing directory with `events`
    pub tracefs: bool,
    /// kernel offers uprobes (`/sys/bus/event_source/devices/uprobe`)
    pub uprobe_pmu: bool,
    pub cap_eff: Option<u64>,
    pub seccomp: Option<u32>,
    /// none | openvz | gvisor | wsl | docker | podman | lxc | nspawn | kubernetes | firecracker
    pub virt: String,
    /// `ID` and `VERSION_ID` of `/etc/os-release` (lower case, empty = unknown): the kernel string does not tell the distribution
    pub os_id: String,
    pub os_version: String,
}

/// `ID=` and `VERSION_ID=` of an os-release text (quotes removed, ID lower case)
pub fn parse_os_release(s: &str) -> (String, String) {
    let (mut id, mut ver) = (String::new(), String::new());
    for l in s.lines().take(100) {
        let l = l.trim();
        if let Some(v) = l.strip_prefix("ID=") {
            id = v.trim_matches(|c| c == (34u8 as char) || c == (39u8 as char)).to_ascii_lowercase();
        } else if let Some(v) = l.strip_prefix("VERSION_ID=") {
            ver = v.trim_matches(|c| c == (34u8 as char) || c == (39u8 as char)).to_string();
        }
    }
    (id, ver)
}

pub const CAP_SYS_ADMIN: u32 = 21;
pub const CAP_PERFMON: u32 = 38;
pub const CAP_BPF: u32 = 39;

/// Options of the kernel configuration that are looked at
const WANTED: [&str; 8] = [
    "CONFIG_BPF_SYSCALL",
    "CONFIG_BPF_EVENTS",
    "CONFIG_UPROBE_EVENTS",
    "CONFIG_KPROBE_EVENTS",
    "CONFIG_BPF_JIT",
    "CONFIG_DEBUG_INFO_BTF",
    "CONFIG_BPF_LSM",
    "CONFIG_BPF_KPROBE_OVERRIDE",
];

const MAX_TEXT: u64 = 4 << 20;

/// Read a small text file (at most 4 MiB); anything unreadable is `None`
fn text(p: &Path) -> Option<String> {
    let f = std::fs::File::open(p).ok()?;
    let mut s = String::new();
    f.take(MAX_TEXT).read_to_string(&mut s).ok()?;
    Some(s)
}

fn num(p: &Path) -> Option<i64> {
    text(p)?.trim().parse().ok()
}

/// `5.15.0-91-generic` → (5, 15, 0); missing parts are 0
pub fn kernel_version(release: &str) -> (u32, u32, u32) {
    let mut it = release.split(|c: char| !c.is_ascii_digit()).filter(|x| !x.is_empty()).map(|x| x.parse::<u32>().unwrap_or(0));
    (it.next().unwrap_or(0), it.next().unwrap_or(0), it.next().unwrap_or(0))
}

/// Parse the text of a kernel configuration: the wanted options that are `y` or `m`
pub fn parse_config(s: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for l in s.lines() {
        let l = l.trim();
        if let Some((k, v)) = l.split_once('=') {
            if (v == "y" || v == "m") && WANTED.contains(&k) {
                out.insert(k.to_string());
            }
        }
    }
    out
}

/// `/proc/config.gz` (gzip) or `/boot/config-<release>`
fn config(root: &Path, release: &str) -> (String, BTreeSet<String>) {
    if let Ok(f) = std::fs::File::open(root.join("proc/config.gz")) {
        let mut s = String::new();
        // the decompressed size is limited as well (a manipulated file must not fill the memory)
        if flate2::read::GzDecoder::new(f.take(MAX_TEXT)).take(MAX_TEXT).read_to_string(&mut s).is_ok() && s.contains("CONFIG_") {
            return ("proc/config.gz".into(), parse_config(&s));
        }
    }
    if !release.is_empty() && !release.contains('/') {
        if let Some(s) = text(&root.join(format!("boot/config-{release}"))) {
            if s.contains("CONFIG_") {
                return (format!("boot/config-{release}"), parse_config(&s));
            }
        }
    }
    (String::new(), BTreeSet::new())
}

/// `none [integrity] confidentiality` → "integrity"
pub fn parse_lockdown(s: &str) -> String {
    match (s.find('['), s.find(']')) {
        (Some(a), Some(b)) if a < b => s[a + 1..b].trim().to_string(),
        _ => String::new(),
    }
}

/// `CapEff:` and `Seccomp:` from the status file of the own process
pub fn parse_status(s: &str) -> (Option<u64>, Option<u32>) {
    let (mut cap, mut sec) = (None, None);
    for l in s.lines() {
        if let Some(v) = l.strip_prefix("CapEff:") {
            cap = u64::from_str_radix(v.trim(), 16).ok();
        } else if let Some(v) = l.strip_prefix("Seccomp:") {
            sec = v.trim().parse().ok();
        }
    }
    (cap, sec)
}

pub fn has_cap(cap_eff: Option<u64>, cap: u32) -> bool {
    cap_eff.is_some_and(|c| c & (1u64 << cap) != 0)
}

/// Virtualisation/container class (heuristics from files; the first hit wins)
pub fn virt(root: &Path) -> String {
    let osrelease = text(&root.join("proc/sys/kernel/osrelease")).unwrap_or_default().to_ascii_lowercase();
    let version = text(&root.join("proc/version")).unwrap_or_default();
    if (root.join("proc/vz").exists() && !root.join("proc/bc").exists()) || root.join("proc/user_beancounters").exists() {
        return "openvz".into();
    }
    // gVisor reports a fixed 4.4.0 kernel built on 10 Jan 2016 (and names itself in some versions)
    if version.contains("gVisor") || (osrelease.trim() == "4.4.0" && version.contains("Jan 10 15:06:54 PST 2016")) {
        return "gvisor".into();
    }
    if osrelease.contains("microsoft") || osrelease.contains("wsl") {
        return "wsl".into();
    }
    // `container=` of PID 1 (readable for root only)
    let environ = std::fs::read(root.join("proc/1/environ")).unwrap_or_default();
    for e in environ.split(|b| *b == 0) {
        if let Some(v) = e.strip_prefix(b"container=") {
            return match String::from_utf8_lossy(v).as_ref() {
                "lxc" | "lxc-libvirt" => "lxc",
                "systemd-nspawn" => "nspawn",
                "podman" => "podman",
                "docker" => "docker",
                _ => "docker",
            }
            .into();
        }
    }
    if root.join(".dockerenv").exists() {
        return "docker".into();
    }
    if root.join("run/.containerenv").exists() {
        return "podman".into();
    }
    let cg = text(&root.join("proc/1/cgroup")).unwrap_or_default();
    if cg.contains("kubepods") {
        return "kubernetes".into();
    }
    if cg.contains("/docker/") || cg.contains("docker-") {
        return "docker".into();
    }
    if cg.contains("/lxc/") || cg.contains("/lxc.payload") {
        return "lxc".into();
    }
    let cmd = text(&root.join("proc/cmdline")).unwrap_or_default();
    if cmd.contains("pci=off") && cmd.contains("reboot=k") {
        return "firecracker".into();
    }
    "none".into()
}

/// Is this class a container whose rights come from the host (no own kernel)?
pub fn is_container(virt: &str) -> bool {
    matches!(virt, "openvz" | "gvisor" | "docker" | "podman" | "lxc" | "nspawn" | "kubernetes")
}

/// Read everything that can be read without risk
pub fn read(root: &Path) -> Passive {
    let kernel = text(&root.join("proc/sys/kernel/osrelease")).unwrap_or_default().trim().to_string();
    let (config_source, config_set) = config(root, &kernel);
    let (cap_eff, seccomp) = parse_status(&text(&root.join("proc/self/status")).unwrap_or_default());
    let btf_vmlinux = std::fs::metadata(root.join("sys/kernel/btf/vmlinux")).map(|m| m.is_file() && m.len() > 0).unwrap_or(false)
        && std::fs::File::open(root.join("sys/kernel/btf/vmlinux")).is_ok();
    let tracefs = ["sys/kernel/tracing", "sys/kernel/debug/tracing"].iter().any(|d| root.join(d).join("events").is_dir());
    let (os_id, os_version) = parse_os_release(&text(&root.join("etc/os-release")).or_else(|| text(&root.join("usr/lib/os-release"))).unwrap_or_default());
    Passive {
        os_id,
        os_version,
        arch: std::env::consts::ARCH.to_string(),
        boot_id: text(&root.join("proc/sys/kernel/random/boot_id")).unwrap_or_default().trim().to_string(),
        btf_vmlinux,
        config_source,
        config_set,
        unpriv_bpf_disabled: num(&root.join("proc/sys/kernel/unprivileged_bpf_disabled")),
        bpf_jit_enable: num(&root.join("proc/sys/net/core/bpf_jit_enable")),
        perf_event_paranoid: num(&root.join("proc/sys/kernel/perf_event_paranoid")),
        lockdown: parse_lockdown(&text(&root.join("sys/kernel/security/lockdown")).unwrap_or_default()),
        tracefs,
        uprobe_pmu: root.join("sys/bus/event_source/devices/uprobe").exists(),
        cap_eff,
        seccomp,
        virt: virt(root),
        kernel,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    pub fn put(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }

    #[test]
    fn kernel_version_parts() {
        assert_eq!(kernel_version("5.15.0-91-generic"), (5, 15, 0));
        assert_eq!(kernel_version("4.18.0-305.el8.x86_64"), (4, 18, 0));
        assert_eq!(kernel_version("6.8"), (6, 8, 0));
        assert_eq!(kernel_version(""), (0, 0, 0));
        assert_eq!(kernel_version("garbage"), (0, 0, 0));
    }

    #[test]
    fn config_text_and_lockdown_and_status() {
        let s = "CONFIG_BPF=y\nCONFIG_BPF_SYSCALL=y\n# CONFIG_BPF_LSM is not set\nCONFIG_DEBUG_INFO_BTF=y\nCONFIG_BPF_JIT=m\nCONFIG_OTHER=y\n";
        let c = parse_config(s);
        assert!(c.contains("CONFIG_BPF_SYSCALL") && c.contains("CONFIG_DEBUG_INFO_BTF") && c.contains("CONFIG_BPF_JIT"));
        assert!(!c.contains("CONFIG_BPF_LSM") && !c.contains("CONFIG_OTHER"));
        assert_eq!(parse_lockdown("none [integrity] confidentiality\n"), "integrity");
        assert_eq!(parse_lockdown("[none] integrity confidentiality"), "none");
        assert_eq!(parse_lockdown(""), "");
        let (cap, sec) = parse_status("Name:\tx\nCapEff:\t000001ffffffffff\nSeccomp:\t2\n");
        assert_eq!(sec, Some(2));
        assert!(has_cap(cap, CAP_SYS_ADMIN) && has_cap(cap, CAP_BPF));
        assert!(!has_cap(Some(0), CAP_SYS_ADMIN) && !has_cap(None, CAP_BPF));
    }

    #[test]
    fn reads_a_full_fixture() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        put(r, "proc/sys/kernel/osrelease", "6.8.0-45-generic\n");
        put(r, "proc/sys/kernel/random/boot_id", "abc-123\n");
        put(r, "sys/kernel/btf/vmlinux", "BTFDATA");
        put(r, "boot/config-6.8.0-45-generic", "CONFIG_BPF_SYSCALL=y\nCONFIG_BPF_EVENTS=y\nCONFIG_DEBUG_INFO_BTF=y\n");
        put(r, "proc/sys/kernel/unprivileged_bpf_disabled", "2\n");
        put(r, "proc/sys/net/core/bpf_jit_enable", "1\n");
        put(r, "proc/sys/kernel/perf_event_paranoid", "4\n");
        put(r, "sys/kernel/security/lockdown", "[none] integrity confidentiality\n");
        put(r, "sys/kernel/tracing/events/x", "");
        put(r, "proc/self/status", "CapEff:\t000001ffffffffff\nSeccomp:\t0\n");
        fs::create_dir_all(r.join("sys/bus/event_source/devices/uprobe")).unwrap();
        let p = read(r);
        assert_eq!(p.kernel, "6.8.0-45-generic");
        assert_eq!(p.boot_id, "abc-123");
        assert!(p.btf_vmlinux && p.tracefs && p.uprobe_pmu);
        assert_eq!(p.config_source, "boot/config-6.8.0-45-generic");
        assert!(p.config_set.contains("CONFIG_BPF_SYSCALL"));
        assert_eq!((p.unpriv_bpf_disabled, p.bpf_jit_enable, p.perf_event_paranoid), (Some(2), Some(1), Some(4)));
        assert_eq!(p.lockdown, "none");
        assert!(has_cap(p.cap_eff, CAP_SYS_ADMIN));
        assert_eq!(p.seccomp, Some(0));
        assert_eq!(p.virt, "none");
    }

    #[test]
    fn config_gz_is_read_and_a_broken_one_is_ignored() {
        use std::io::Write;
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        put(r, "proc/sys/kernel/osrelease", "5.10.0\n");
        let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(b"CONFIG_BPF_SYSCALL=y\nCONFIG_UPROBE_EVENTS=y\n").unwrap();
        fs::create_dir_all(r.join("proc")).unwrap();
        fs::write(r.join("proc/config.gz"), z.finish().unwrap()).unwrap();
        let p = read(r);
        assert_eq!(p.config_source, "proc/config.gz");
        assert!(p.config_set.contains("CONFIG_UPROBE_EVENTS"));
        // damaged gzip → falls back to /boot/config, then to "unknown"
        fs::write(r.join("proc/config.gz"), b"not gzip at all").unwrap();
        put(r, "boot/config-5.10.0", "CONFIG_BPF_JIT=y\n");
        assert_eq!(read(r).config_source, "boot/config-5.10.0");
        fs::remove_file(r.join("boot/config-5.10.0")).unwrap();
        let p = read(r);
        assert!(p.config_source.is_empty() && p.config_set.is_empty());
    }

    #[test]
    fn empty_root_is_not_an_error() {
        let d = tempfile::tempdir().unwrap();
        let p = read(d.path());
        assert!(p.kernel.is_empty() && !p.btf_vmlinux && p.cap_eff.is_none() && p.lockdown.is_empty());
        assert_eq!(p.virt, "none");
    }

    #[test]
    fn virtualisation_classes() {
        let mk = |files: &[(&str, &str)]| {
            let d = tempfile::tempdir().unwrap();
            for (p, b) in files {
                put(d.path(), p, b);
            }
            let v = virt(d.path());
            (d, v)
        };
        assert_eq!(mk(&[("proc/vz/x", "")]).1, "openvz");
        assert_eq!(mk(&[("proc/user_beancounters", "")]).1, "openvz");
        // inside the host of OpenVZ (proc/bc exists) it is not a container
        assert_eq!(mk(&[("proc/vz/x", ""), ("proc/bc/x", "")]).1, "none");
        assert_eq!(mk(&[("proc/sys/kernel/osrelease", "4.4.0\n"), ("proc/version", "Linux version 4.4.0 #1 SMP Sun Jan 10 15:06:54 PST 2016")]).1, "gvisor");
        assert_eq!(mk(&[("proc/sys/kernel/osrelease", "5.15.153-microsoft-standard-WSL2\n")]).1, "wsl");
        assert_eq!(mk(&[(".dockerenv", "")]).1, "docker");
        assert_eq!(mk(&[("run/.containerenv", "")]).1, "podman");
        assert_eq!(mk(&[("proc/1/cgroup", "0::/kubepods/burstable/x\n")]).1, "kubernetes");
        assert_eq!(mk(&[("proc/1/cgroup", "0::/lxc.payload.c1/\n")]).1, "lxc");
        assert_eq!(mk(&[("proc/cmdline", "console=ttyS0 reboot=k panic=1 pci=off\n")]).1, "firecracker");
        assert!(is_container("docker") && is_container("openvz") && !is_container("wsl") && !is_container("none"));
    }
}
