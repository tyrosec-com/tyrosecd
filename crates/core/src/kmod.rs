//! Files of the kernel module directory (`/lib/modules/<release>/…`) despite the service hardening (0.9.15).
//!
//! The systemd unit sets `ProtectKernelModules=yes`, which makes `/usr/lib/modules` inaccessible inside the service –
//! the module check and the USB storage inventory then never ran (live data 08.12.2026: "modules.dep missing" on all
//! servers, `usb_storage.driver = none` everywhere). The setting stays (together with the missing CAP_SYS_MODULE it
//! keeps module loading away from the agent); the files are read read-only through the root of PID 1 instead
//! (`/proc/1/root`, the host's view of the file system; needs CAP_SYS_PTRACE, which the unit grants). No module is ever
//! loaded by this.

/// Candidate paths for `name` in the module directory of kernel `release`, in the order they are tried: the own view
/// first (works without the hardening, e.g. `tyrosecd check` from a shell), then through PID 1's root.
pub fn candidates(release: &str, name: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(4);
    for root in ["", "/proc/1/root"] {
        for dir in ["/lib/modules", "/usr/lib/modules"] {
            out.push(format!("{root}{dir}/{release}/{name}"));
        }
    }
    out
}

/// Running kernel release (`uname -r`)
pub fn release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string()
}

/// Content of a file of the module directory of the running kernel; `None` if it cannot be read anywhere
/// (container without module directory, unusual layout). Regular files of at most 64 MiB only.
pub fn read(name: &str) -> Option<String> {
    read_for(&release(), name)
}

pub fn read_for(release: &str, name: &str) -> Option<String> {
    if release.is_empty() || release.contains('/') || release.contains("..") || name.contains("..") {
        return None;
    }
    candidates(release, name).into_iter().find_map(|p| {
        let m = std::fs::metadata(&p).ok()?;
        if !m.is_file() || m.len() > 64 << 20 {
            return None;
        }
        std::fs::read_to_string(&p).ok().filter(|s| !s.is_empty())
    })
}

/// Loaded modules from `/proc/modules` with their taint flags: (name, flags such as "OE"; empty = in-tree and signed)
pub fn loaded(proc_modules: &str) -> Vec<(String, String)> {
    proc_modules
        .lines()
        .filter_map(|l| {
            let name = l.split_whitespace().next()?.to_string();
            let flags = l
                .trim_end()
                .rsplit_once('(')
                .and_then(|(_, r)| r.strip_suffix(')'))
                .filter(|f| !f.is_empty() && f.chars().all(|c| c.is_ascii_uppercase()))
                .unwrap_or("");
            Some((name, flags.to_string()))
        })
        .collect()
}

/// Taint flags that mark a module as not shipped with the distribution's kernel: `O` out-of-tree, `E` unsigned,
/// `P` proprietary, `C` staging
pub fn foreign_taint(flags: &str) -> bool {
    flags.chars().any(|c| matches!(c, 'O' | 'E' | 'P' | 'C'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidates_cover_usrmerge_and_pid1_root() {
        let c = candidates("6.8.0-49-generic", "modules.dep");
        assert_eq!(c[0], "/lib/modules/6.8.0-49-generic/modules.dep");
        assert!(c.contains(&"/proc/1/root/usr/lib/modules/6.8.0-49-generic/modules.dep".to_string()));
        assert!(read_for("../etc", "x").is_none());
        assert!(read_for("6.8", "../../etc/shadow").is_none());
        assert!(read_for("", "modules.dep").is_none());
    }

    #[test]
    fn taint_flags_from_proc_modules() {
        let m = "vboxdrv 491520 2 vboxnetadp,vboxnetflt, Live 0x0000000000000000 (OE)\n\
                 ext4 1069056 1 - Live 0x0000000000000000\n\
                 nvidia 56807424 1 - Live 0x0000000000000000 (POE)\n\
                 xt_conntrack 16384 3 - Live 0x0000000000000000\n";
        let l = loaded(m);
        assert_eq!(l[0], ("vboxdrv".to_string(), "OE".to_string()));
        assert_eq!(l[1], ("ext4".to_string(), String::new()));
        assert!(foreign_taint(&l[0].1) && foreign_taint(&l[2].1));
        assert!(!foreign_taint(&l[1].1) && !foreign_taint(&l[3].1));
    }
}
