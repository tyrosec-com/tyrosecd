//! Level decision (stage E0) from the passive reading and the answer of the active probe.
//!
//! Levels: A = BTF + ring buffer + tracepoint programs (CO-RE possible, the only level planned for productive sensors),
//! B = programs load but ring buffer or BTF is missing (perf buffer, tracepoints), C = only tracepoints/kprobes without
//! BTF and ring buffer, D = not usable. The result is information only: no alarm, no score.

use crate::passive::{has_cap, is_container, kernel_version, Passive, CAP_BPF, CAP_SYS_ADMIN};
use crate::sysbpf::*;
use serde::{Deserialize, Serialize};

/// Result in the inventory (`ebpf`)
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
pub struct Ebpf {
    /// A | B | C | D
    pub level: String,
    /// ok, no_bpf_syscall, eperm, no_btf, no_ringbuf, lockdown, container, seccomp, kernel_blocklist, kernel_old (below 5.8),
    /// passive_only (files read only, no bpf(2) call),
    /// disabled_by_config, probe_timeout, probe_failed, not_linux
    pub reason: String,
    /// what works: tracepoint, raw_tp, kprobe, uprobe, tracing_fentry (inferred), ringbuf, perf_buffer, btf_vmlinux, btf_load, jit
    pub features: Vec<String>,
    pub kernel: String,
    /// Unix seconds
    pub probed_at: i64,
    pub boot_id: String,
    pub arch: String,
    pub virt: String,
    /// lockdown mode of the kernel ("" = unknown)
    pub lockdown: String,
    /// was the active probe (child process) run?
    pub active_probe: bool,
    pub probe_ms: u64,
    /// `passive` (files read only, no bpf(2) call) or `active` (child process with minimal bpf(2) calls ran)
    #[serde(default)]
    pub check: String,
    /// sensors that run: always empty in E0
    pub active: Vec<String>,
}

/// Lowest kernel (major, minor) for which the active `bpf(2)` probe may run at all
pub const MIN_ACTIVE_KERNEL: (u32, u32) = (5, 8);

/// The kernel release without a package-style prefix (`linux-5.10.0-1`, `linux-image-5.10...`)
pub fn normalize_kernel(k: &str) -> &str {
    let k = k.trim();
    k.strip_prefix("linux-image-").or_else(|| k.strip_prefix("linux-")).unwrap_or(k)
}

/// SUSE style release: `4.12.14-122-default`, `5.14.21-150400.24.100-default`, `...-azure`, `-150xxx` build numbers. Without a checked
/// positive list EVERY such kernel is blocked (SLES 12/15 and their service packs back-port BPF code heavily).
fn suse_like(k: &str) -> bool {
    if k.contains("-default") || k.contains("-azure") || k.contains(".suse") {
        return true;
    }
    // `-15NNNN.` build number of SLE 15 (150000 ... 160000)
    k.split('-').skip(1).any(|part| {
        let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.len() == 6 && (digits.starts_with("15") || digits.starts_with("16"))
    })
}

/// Known problem kernels and distributions: the active probe is skipped, level D. Returns the id of the entry. Matches the NAME of
/// the kernel (suffix of the release string) as well as the version, because a distribution kernel with back-ports does not tell its
/// BPF code by its version number (review 2026-12-19, M1). Unclear = blocked. Extendable by a local file.
pub fn blocklist(kernel: &str, extra: &[String]) -> Option<String> {
    let kernel = normalize_kernel(kernel);
    // RHEL 7/8/9 and clones (.el7, .el8, .el9, .el10 ...; 4.18 and 5.14 with heavy back-ports; kernel panics known for 8.1 and 9.4+).
    // Every enterprise-Linux kernel is blocked until a positive list is documented. Fedora (.fc) is not part of it.
    if let Some(i) = kernel.find(".el") {
        if kernel[i + 3..].starts_with(|c: char| c.is_ascii_digit()) {
            return Some(if kernel.contains("uek") { "oracle-uek".into() } else { "rhel-family".into() });
        }
    }
    // RHEL 9 style numbers (5.14.0-NNN), with or without a distribution suffix: only Red Hat uses them (Ubuntu OEM 5.14.0-10xx is 20.04 HWE)
    if kernel.starts_with("5.14.0-") {
        return Some("rhel9-5.14.0".into());
    }
    // Oracle UEK of every version
    if kernel.contains("uek") {
        return Some("oracle-uek".into());
    }
    // Amazon Linux 1 and 2 (also with their 5.10 kernel); Amazon Linux 2023 (`.amzn2023.`) is a different kernel
    if kernel.contains(".amzn2.") || kernel.contains(".amzn1.") || kernel.ends_with(".amzn2") || kernel.ends_with(".amzn1") {
        return Some("amazon-linux-1-2".into());
    }
    // Debian 9 / 10 (also their back-port kernels, which name the release in the package version)
    for s in [".deb9", ".deb10", "~deb9", "~deb10", "+deb9", "+deb10"] {
        if kernel.contains(s) && !kernel[kernel.find(s).unwrap() + s.len()..].starts_with(|c: char| c.is_ascii_digit()) {
            return Some("debian-9-10".into());
        }
    }
    if suse_like(kernel) {
        return Some("suse".into());
    }
    // only information, not blocked: Linux-stable 5.10.200+ with BPF-LSM (we never use BPF-LSM)
    for e in extra {
        let e = e.trim();
        if !e.is_empty() && !e.starts_with('#') && kernel.contains(e) {
            return Some(format!("local:{e}"));
        }
    }
    None
}

/// Distributions whose kernels are not tried actively (from `/etc/os-release`; the kernel string does not tell a back-port kernel
/// such as an Ubuntu 20.04 HWE 5.15 or a Debian 10 back-port 5.10). Empty positive list: everything named here is blocked.
pub fn os_blocked(p: &Passive) -> Option<&'static str> {
    let major: u32 = p.os_version.split('.').next().and_then(|x| x.parse().ok()).unwrap_or(0);
    let minor: u32 = p.os_version.split('.').nth(1).and_then(|x| x.parse().ok()).unwrap_or(0);
    match p.os_id.as_str() {
        "ubuntu" if (major, minor) <= (20, 4) => Some("os_ubuntu_le_20_04"),
        "debian" if major != 0 && major <= 10 => Some("os_debian_le_10"),
        "rhel" | "centos" | "rocky" | "almalinux" | "ol" | "scientific" | "cloudlinux" | "eurolinux" | "amzn" if p.os_id == "amzn" => {
            // Amazon Linux 1 ("2018.03") and 2; 2023 is fine
            if major == 2 || major == 2018 || major == 1 { Some("os_amazon_linux_1_2") } else { None }
        }
        "rhel" | "centos" | "rocky" | "almalinux" | "ol" | "scientific" | "cloudlinux" | "eurolinux" if major <= 8 || (major == 9 && minor < 4) => Some("os_rhel_family_lt_9_4"),
        "sles" | "sles_sap" | "sled" | "sle-micro" | "suse" | "opensuse-leap" => Some("os_suse"),
        _ => None,
    }
}

/// Reason why the active probe must not be run at all (None = may run)
pub fn skip_active(p: &Passive, extra_blocklist: &[String]) -> Option<&'static str> {
    skip_active_ex(p, extra_blocklist, false)
}

/// `force` = the person at the keyboard typed `--active --force`: kernel/distribution lists and the version limit are skipped (rights,
/// lockdown, container and configuration checks stay).
pub fn skip_active_ex(p: &Passive, extra_blocklist: &[String], force: bool) -> Option<&'static str> {
    if !cfg!(target_os = "linux") {
        return Some("not_linux");
    }
    if !force {
        if blocklist(&p.kernel, extra_blocklist).is_some() {
            return Some("kernel_blocklist");
        }
        if os_blocked(p).is_some() {
            return Some("os_blocklist");
        }
    }
    if matches!(p.virt.as_str(), "openvz" | "gvisor") {
        return Some("container");
    }
    // the active probe (fork + bpf(2) calls) is only done where the sensors could ever run: 5.8 or newer (ring buffer,
    // CAP_BPF, BTF). Older kernels (RHEL 7/8 4.18, Ubuntu 18.04 4.15, Amazon Linux 2 4.14, SLES 12/15 4.12, UEK 4.14/5.4,
    // everything from 4.9 to 5.7) are only read passively: their BPF code is back-ported and an answer would change nothing.
    let (maj, min, _) = kernel_version(normalize_kernel(&p.kernel));
    if p.kernel.is_empty() || (maj, min) < if force { (4, 9) } else { MIN_ACTIVE_KERNEL } {
        return Some("kernel_old");
    }
    // without kernel BTF there is no level A and nothing to learn from a probe
    if !p.btf_vmlinux && !force {
        return Some("no_btf");
    }
    if p.lockdown == "confidentiality" {
        return Some("lockdown");
    }
    // a configuration was found and bpf(2) is switched off there
    if !p.config_source.is_empty() && !p.config_set.contains("CONFIG_BPF_SYSCALL") {
        return Some("disabled_by_config");
    }
    if p.cap_eff.is_some() && !has_cap(p.cap_eff, CAP_SYS_ADMIN) && !has_cap(p.cap_eff, CAP_BPF) {
        return Some(if is_container(&p.virt) { "container" } else { "eperm" });
    }
    None
}

fn d(p: &Passive, reason: &str, features: Vec<String>) -> Ebpf {
    Ebpf {
        level: "D".into(),
        reason: reason.into(),
        features,
        kernel: p.kernel.clone(),
        boot_id: p.boot_id.clone(),
        arch: p.arch.clone(),
        virt: p.virt.clone(),
        lockdown: p.lockdown.clone(),
        ..Default::default()
    }
}

/// Level from the passive reading and (if run) the active answer
pub fn decide(p: &Passive, extra_blocklist: &[String], active: Option<&Outcome>) -> Ebpf {
    let mut feats: Vec<String> = Vec::new();
    if p.btf_vmlinux {
        feats.push("btf_vmlinux".into());
    }
    if p.uprobe_pmu || p.config_set.contains("CONFIG_UPROBE_EVENTS") {
        feats.push("uprobe".into());
    }
    if p.bpf_jit_enable.is_some_and(|v| v != 0) {
        feats.push("jit".into());
    }
    let (maj, min, _) = kernel_version(&p.kernel);
    let mut e = match active {
        None => {
            // `passive_only`: nothing forbids the active probe, it was just not asked for (standard build, no local key)
            let why = skip_active(p, extra_blocklist).unwrap_or("passive_only");
            d(p, why, feats)
        }
        Some(Outcome::Timeout) => d(p, "probe_timeout", feats),
        Some(Outcome::Failed(_)) => d(p, "probe_failed", feats),
        Some(Outcome::Killed(sig)) => {
            // SIGSYS = a seccomp filter with the kill action forbids bpf(2)
            let why = if *sig == libc_sigsys() || p.seccomp == Some(2) {
                "seccomp"
            } else {
                "probe_failed"
            };
            d(p, why, feats)
        }
        Some(Outcome::Done(s)) => {
            if s.r[MAP_ARRAY] == 38 {
                d(p, "no_bpf_syscall", feats)
            } else if matches!(s.r[MAP_ARRAY], 1 | 13) {
                // error: forbidden – by a filter, by missing rights in a container, or in general
                let why = if p.seccomp == Some(2) {
                    "seccomp"
                } else if is_container(&p.virt) {
                    "container"
                } else {
                    "eperm"
                };
                d(p, why, feats)
            } else if !s.ok(MAP_ARRAY) || !s.ok(PROG_SOCKET) {
                d(p, "probe_failed", feats)
            } else {
                let tp = s.ok(PROG_TRACEPOINT);
                let raw = s.ok(PROG_RAW_TP);
                let kp = s.ok(PROG_KPROBE);
                let ring = s.ok(MAP_RINGBUF);
                let perf = s.ok(MAP_PERF);
                if tp {
                    feats.push("tracepoint".into());
                }
                if raw {
                    feats.push("raw_tp".into());
                }
                if kp {
                    feats.push("kprobe".into());
                }
                if ring {
                    feats.push("ringbuf".into());
                }
                if perf {
                    feats.push("perf_buffer".into());
                }
                if s.ok(BTF_LOAD) {
                    feats.push("btf_load".into());
                }
                // fentry/fexit cannot be tried without a target: inferred (kernel >= 5.5 with kernel BTF and tracepoint programs)
                if p.btf_vmlinux && tp && (maj, min) >= (5, 5) {
                    feats.push("tracing_fentry".into());
                }
                let (level, reason) = if tp && ring && p.btf_vmlinux {
                    ("A", "ok")
                } else if tp && (ring || p.btf_vmlinux) {
                    // programs load, but ring buffer or BTF is missing
                    ("B", if p.btf_vmlinux { "no_ringbuf" } else { "no_btf" })
                } else if tp || kp {
                    ("C", if p.btf_vmlinux { "no_ringbuf" } else { "no_btf" })
                } else {
                    ("D", "probe_failed")
                };
                let mut r = d(p, reason, feats);
                r.level = level.into();
                r
            }
        }
    };
    // lockdown "integrity" does not stop tracepoint programs: noted as a feature-free remark only via `lockdown`
    e.active_probe = active.is_some();
    e.check = if active.is_some() { "active" } else { "passive" }.into();
    e.active = vec![];
    e
}

#[cfg(target_os = "linux")]
fn libc_sigsys() -> i32 {
    libc::SIGSYS
}
#[cfg(not(target_os = "linux"))]
fn libc_sigsys() -> i32 {
    31
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn base() -> Passive {
        Passive {
            kernel: "6.8.0-45-generic".into(),
            arch: "x86_64".into(),
            boot_id: "b".into(),
            btf_vmlinux: true,
            cap_eff: Some(!0),
            seccomp: Some(0),
            virt: "none".into(),
            bpf_jit_enable: Some(1),
            ..Default::default()
        }
    }
    fn ok_steps() -> Steps {
        Steps { r: [0; N_STEPS] }
    }

    #[test]
    fn level_a_when_everything_works() {
        let e = decide(&base(), &[], Some(&Outcome::Done(ok_steps())));
        assert_eq!((e.level.as_str(), e.reason.as_str()), ("A", "ok"));
        for f in ["tracepoint", "raw_tp", "ringbuf", "btf_vmlinux", "tracing_fentry", "jit", "btf_load"] {
            assert!(e.features.iter().any(|x| x == f), "{f} missing in {:?}", e.features);
        }
        assert!(e.active.is_empty() && e.active_probe);
    }

    #[test]
    fn level_b_without_ringbuf_or_without_btf() {
        let mut s = ok_steps();
        s.r[MAP_RINGBUF] = 22;
        let e = decide(&base(), &[], Some(&Outcome::Done(s)));
        assert_eq!((e.level.as_str(), e.reason.as_str()), ("B", "no_ringbuf"));
        let mut p = base();
        p.btf_vmlinux = false;
        let e = decide(&p, &[], Some(&Outcome::Done(ok_steps())));
        assert_eq!((e.level.as_str(), e.reason.as_str()), ("B", "no_btf"));
        assert!(!e.features.iter().any(|x| x == "tracing_fentry"));
    }

    #[test]
    fn level_c_without_btf_and_ringbuf() {
        let mut p = base();
        p.btf_vmlinux = false;
        p.kernel = "4.19.0-25-amd64".into();
        let mut s = ok_steps();
        s.r[MAP_RINGBUF] = 22;
        let e = decide(&p, &[], Some(&Outcome::Done(s)));
        assert_eq!((e.level.as_str(), e.reason.as_str()), ("C", "no_btf"));
    }

    #[test]
    fn simulated_failures_become_level_d_with_a_reason() {
        let mut s = Steps::default();
        s.r[MAP_ARRAY] = 1; // EPERM
        let e = decide(&base(), &[], Some(&Outcome::Done(s)));
        assert_eq!((e.level.as_str(), e.reason.as_str()), ("D", "eperm"));
        let mut p = base();
        p.seccomp = Some(2);
        assert_eq!(decide(&p, &[], Some(&Outcome::Done(s))).reason, "seccomp");
        let mut p = base();
        p.virt = "docker".into();
        assert_eq!(decide(&p, &[], Some(&Outcome::Done(s))).reason, "container");
        s.r[MAP_ARRAY] = 38; // ENOSYS
        assert_eq!(decide(&base(), &[], Some(&Outcome::Done(s))).reason, "no_bpf_syscall");
        s.r[MAP_ARRAY] = 22; // EINVAL on the very first call: unclear → probe_failed
        assert_eq!(decide(&base(), &[], Some(&Outcome::Done(s))).reason, "probe_failed");
        assert_eq!(decide(&base(), &[], Some(&Outcome::Timeout)).reason, "probe_timeout");
        assert_eq!(decide(&base(), &[], Some(&Outcome::Failed("fork".into()))).reason, "probe_failed");
        assert_eq!(decide(&base(), &[], Some(&Outcome::Killed(11))).reason, "probe_failed");
        assert_eq!(decide(&base(), &[], Some(&Outcome::Killed(31))).reason, "seccomp");
        for o in [Outcome::Timeout, Outcome::Failed("x".into()), Outcome::Killed(9)] {
            assert_eq!(decide(&base(), &[], Some(&o)).level, "D");
        }
    }

    #[test]
    fn skip_reasons_without_active_probe() {
        let mut p = base();
        p.kernel = "5.15.0-0.30.20.el8uek.x86_64".into();
        assert_eq!(decide(&p, &[], None).reason, "kernel_blocklist");
        assert!(!decide(&p, &[], None).active_probe);
        for k in ["4.18.0-147.8.1.el8_1.x86_64", "5.14.0-427.13.1.el9_4.x86_64", "5.14.0-284.11.1.el9_2.x86_64", "4.18.0-305.el8.x86_64"] {
            assert_eq!(blocklist(k, &[]).as_deref(), Some("rhel-family"), "{k}");
        }
        assert_eq!(blocklist("6.8.0-45-generic", &["# c".into(), "6.8.0-45".into()]).as_deref(), Some("local:6.8.0-45"));
        for (virt, why) in [("openvz", "container"), ("gvisor", "container")] {
            let mut p = base();
            p.virt = virt.into();
            assert_eq!(decide(&p, &[], None).reason, why);
        }
        let mut p = base();
        p.kernel = "3.10.0-1160.el7.x86_64".into();
        assert_eq!(decide(&p, &[], None).reason, "kernel_blocklist");
        p.kernel = "3.10.0-1160".into();
        assert_eq!(decide(&p, &[], None).reason, "kernel_old");
        let mut p = base();
        p.lockdown = "confidentiality".into();
        assert_eq!(decide(&p, &[], None).reason, "lockdown");
        let mut p = base();
        p.config_source = "proc/config.gz".into();
        p.config_set = BTreeSet::new();
        assert_eq!(decide(&p, &[], None).reason, "disabled_by_config");
        let mut p = base();
        p.cap_eff = Some(0);
        assert_eq!(decide(&p, &[], None).reason, "eperm");
        p.virt = "docker".into();
        assert_eq!(decide(&p, &[], None).reason, "container");
        assert_eq!(skip_active(&base(), &[]), None);
    }

    #[test]
    fn lockdown_integrity_does_not_block() {
        let mut p = base();
        p.lockdown = "integrity".into();
        assert_eq!(skip_active(&p, &[]), None);
    }
}

#[cfg(test)]
mod kernel_table_tests {
    use super::*;
    use crate::passive;

    fn p(kernel: &str, os: &str, ver: &str, btf: bool) -> Passive {
        Passive { kernel: kernel.into(), os_id: os.into(), os_version: ver.into(), btf_vmlinux: btf, cap_eff: Some(!0), seccomp: Some(0), virt: "none".into(), boot_id: "b".into(), ..Default::default() }
    }

    /// (release string, os-release ID, VERSION_ID, description, may the ACTIVE probe run?). Review 2026-12-19: by NAME and distribution, not
    /// by version alone. Positive list: Ubuntu 22.04+, Debian 11+, Amazon Linux 2023, Fedora, vanilla kernels from 5.8 with BTF.
    const TABLE: &[(&str, &str, &str, &str, bool)] = &[
        ("3.10.0-1160.el7.x86_64", "centos", "7", "CentOS 7", false),
        ("4.9.0-19-amd64", "debian", "9", "Debian 9", false),
        ("4.12.14-122.20-default", "sles", "12.5", "SLES 12 SP5", false),
        ("4.12.14-150.47-default", "sles", "15.1", "SLES 15 SP1", false),
        ("5.3.18-150300.59.93-default", "sles", "15.3", "SLES 15 SP3", false),
        ("5.14.21-150400.24.100-default", "sles", "15.4", "SLES 15 SP4", false),
        ("6.4.0-150600.23.14-default", "sles", "15.6", "SLES 15 SP6", false),
        ("6.4.0-150600.8-azure", "sles", "15.6", "SLES azure", false),
        ("4.14.355-275.570.amzn2.x86_64", "amzn", "2", "Amazon Linux 2 4.14", false),
        ("5.10.226-214.880.amzn2.x86_64", "amzn", "2", "Amazon Linux 2 5.10", false),
        ("5.10.226-214.880.amzn2.aarch64", "amzn", "2", "Amazon Linux 2 5.10 arm", false),
        ("4.9.327-0.amzn1.x86_64", "amzn", "2018.03", "Amazon Linux 1", false),
        ("6.1.115-126.197.amzn2023.x86_64", "amzn", "2023", "Amazon Linux 2023", true),
        ("4.15.0-213-generic", "ubuntu", "18.04", "Ubuntu 18.04", false),
        ("5.4.0-182-generic", "ubuntu", "20.04", "Ubuntu 20.04", false),
        ("5.15.0-107-generic", "ubuntu", "20.04", "Ubuntu 20.04 HWE 5.15", false),
        ("5.8.0-63-generic", "ubuntu", "20.04", "Ubuntu 20.04 HWE 5.8", false),
        ("5.14.0-1058-oem", "ubuntu", "20.04", "Ubuntu 20.04 OEM 5.14", false),
        ("5.15.0-107-generic", "ubuntu", "22.04", "Ubuntu 22.04", true),
        ("6.8.0-45-generic", "ubuntu", "24.04", "Ubuntu 24.04", true),
        ("4.19.0-27-amd64", "debian", "10", "Debian 10", false),
        ("5.10.0-0.deb10.30-amd64", "debian", "10", "Debian 10 back-port 5.10 (.deb10)", false),
        ("5.10.0-0.bpo.15-amd64", "debian", "10", "Debian 10 back-port 5.10", false),
        ("6.1.0-0.deb11.17~deb10-amd64", "debian", "11", "name with ~deb10", false),
        ("5.10.0-28-amd64", "debian", "11", "Debian 11", true),
        ("6.1.0-21-amd64", "debian", "12", "Debian 12", true),
        ("4.18.0-513.el8.x86_64", "rhel", "8.9", "RHEL 8.9", false),
        ("4.18.0-147.8.1.el8_1.x86_64", "rhel", "8.1", "RHEL 8.1", false),
        ("5.14.0-70.13.1.el9_0.x86_64", "rhel", "9.0", "RHEL 9.0", false),
        ("5.14.0-162.6.1.el9_1.x86_64", "rocky", "9.1", "Rocky 9.1", false),
        ("5.14.0-284.11.1.el9_2.x86_64", "almalinux", "9.2", "Alma 9.2", false),
        ("5.14.0-362.8.1.el9_3.x86_64", "rhel", "9.3", "RHEL 9.3", false),
        ("5.14.0-427.13.1.el9_4.x86_64", "rhel", "9.4", "RHEL 9.4 (known bad)", false),
        ("5.14.0-410", "rhel", "9.4", "5.14.0-410 without suffix", false),
        ("5.14.0-284", "", "", "5.14.0-284 without suffix and OS", false),
        ("5.15.0-0.30.20.el8uek.x86_64", "ol", "8.6", "Oracle UEK known bad", false),
        ("5.15.0-209.161.7.2.el9uek.x86_64", "ol", "9.3", "Oracle UEK 7", false),
        ("5.4.17-2136.320.7.el8uek.x86_64", "ol", "8.9", "Oracle UEK 6", false),
        ("linux-5.10.0-1", "debian", "11", "prefixed string, Debian 11", true),
        ("linux-5.4.0-1", "ubuntu", "22.04", "prefixed old kernel", false),
        ("5.7.19", "", "", "mainline 5.7", false),
        ("5.8.0", "", "", "mainline 5.8", true),
        ("6.12.5", "fedora", "41", "Fedora 41", true),
        ("6.12.5-200.fc41.x86_64", "fedora", "41", "Fedora with suffix", true),
        ("7.0.1", "", "", "future kernel", true),
        ("0.0.0", "", "", "unparsable", false),
        ("", "", "", "unknown", false),
    ];

    #[test]
    fn the_active_probe_runs_only_where_the_kernel_name_and_the_distribution_allow_it() {
        for (k, os, v, name, may) in TABLE {
            assert_eq!(skip_active(&p(k, os, v, true), &[]).is_none(), *may, "{name}: {k} ({os} {v})");
            // without kernel BTF never
            assert!(skip_active(&p(k, os, v, false), &[]).is_some(), "{name} without BTF");
        }
        assert!(TABLE.len() >= 35);
    }

    #[test]
    fn force_skips_the_lists_but_not_the_rights() {
        let blocked = p("5.10.226-214.880.amzn2.x86_64", "amzn", "2", true);
        assert_eq!(skip_active(&blocked, &[]), Some("kernel_blocklist"));
        assert_eq!(skip_active_ex(&blocked, &[], true), None);
        let old = p("4.15.0-213-generic", "ubuntu", "18.04", false);
        assert_eq!(skip_active_ex(&old, &[], true), None);
        let mut noperm = blocked.clone();
        noperm.cap_eff = Some(0);
        assert_eq!(skip_active_ex(&noperm, &[], true), Some("eperm"));
        let mut lock = blocked.clone();
        lock.lockdown = "confidentiality".into();
        assert_eq!(skip_active_ex(&lock, &[], true), Some("lockdown"));
    }

    #[test]
    fn os_release_is_parsed() {
        assert_eq!(passive::parse_os_release("NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"20.04\"\n"), ("ubuntu".to_string(), "20.04".to_string()));
        assert_eq!(passive::parse_os_release("ID='Amzn'\nVERSION_ID=2\n"), ("amzn".to_string(), "2".to_string()));
        assert_eq!(passive::parse_os_release(""), (String::new(), String::new()));
    }

    #[test]
    fn passive_answer_names_the_first_obstacle_or_passive_only() {
        let e = decide(&p("6.8.0-45-generic", "ubuntu", "24.04", true), &[], None);
        assert_eq!((e.level.as_str(), e.reason.as_str(), e.check.as_str(), e.active_probe), ("D", "passive_only", "passive", false));
        assert_eq!(decide(&p("4.15.0-213-generic", "ubuntu", "18.04", true), &[], None).reason, "os_blocklist");
        assert_eq!(decide(&p("4.15.0-213-generic", "", "", true), &[], None).reason, "kernel_old");
        assert_eq!(decide(&p("6.8.0-45-generic", "", "", false), &[], None).reason, "no_btf");
        assert_eq!(decide(&p("6.8.0-45-generic", "ubuntu", "20.04", true), &[], None).reason, "os_blocklist");
        assert_eq!(decide(&p("5.14.0-427.13.1.el9_4.x86_64", "rhel", "9.4", true), &[], None).reason, "kernel_blocklist");
        let a = decide(&p("6.8.0-45-generic", "ubuntu", "24.04", true), &[], Some(&Outcome::Done(Steps { r: [0; N_STEPS] })));
        assert_eq!(a.check, "active");
    }
}
