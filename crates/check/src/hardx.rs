//! Package C (release 0.9.17): recommendations for web servers on Linux – "hints", never a score deduction.
//!
//! About two dozen checks of the kind a hardening guide lists (kernel parameters, mount options, logging, legacy
//! services, package signatures, SSH/MySQL/SNMP/TLS settings, see `hardxcfg`). Every finding is
//!   * category `Hardening` (never an alert, the traffic light stays green),
//!   * severity `Info` (so even a control center that does not know the names deducts nothing),
//!   * named `hint_*`; the detail text carries: why, the fix, a **warning what can break**, and how to mark it as intended.
//!
//! Host safety: only reads (`/proc/sys`, `/proc/self/mountinfo`, `/etc/*` files, `lstat` of a few fixed folders) through
//! the safe reader (`tyrosd_core::fsutil`: regular files only, size limit, never a FIFO/device/network or FUSE mount).
//! Nothing is started (no `sysctl`, `sshd -T`, `auditctl`, `mount`), nothing is written, no thread is created. A missing
//! file, an unknown format, a container or a minimal system without the component means "not applicable" – no finding.

use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use tyrosd_core::fsutil;

use crate::protect::{self, Hit};
use crate::{Category, Ctx, Severity};

/// Limit for one configuration file read by the hints
pub const CONF_MAX: u64 = 256 * 1024;
const MOUNTINFO_MAX: u64 = 512 * 1024;
/// Folder entries looked at per folder
const MAX_ENTRIES: usize = 400;

/// The system to judge: `root` is empty for the running system, otherwise a mounted tree (tests, offline scan)
pub struct Env {
    pub root: String,
}

impl Env {
    pub fn new(sysroot: &str) -> Env {
        Env { root: if sysroot == "/" { String::new() } else { sysroot.trim_end_matches('/').to_string() } }
    }

    pub fn p(&self, abs: &str) -> String {
        format!("{}{}", self.root, abs)
    }

    /// Text of a regular local file (limit `cap`); `None`: missing, special, too large, network/FUSE
    pub fn text(&self, abs: &str, cap: u64) -> Option<String> {
        fsutil::safe_read_string(self.p(abs), cap)
    }

    pub fn conf(&self, abs: &str) -> Option<String> {
        self.text(abs, CONF_MAX)
    }

    pub fn exists(&self, abs: &str) -> bool {
        let p = self.p(abs);
        !fsutil::is_network_path(Path::new(&p)) && std::fs::symlink_metadata(&p).is_ok()
    }

    pub fn is_dir(&self, abs: &str) -> bool {
        let p = self.p(abs);
        !fsutil::is_network_path(Path::new(&p)) && std::fs::metadata(&p).map(|m| m.is_dir()).unwrap_or(false)
    }

    /// Size of a regular file (no symlink followed)
    pub fn size(&self, abs: &str) -> Option<u64> {
        let p = self.p(abs);
        if fsutil::is_network_path(Path::new(&p)) {
            return None;
        }
        std::fs::symlink_metadata(&p).ok().filter(|m| m.is_file()).map(|m| m.len())
    }

    /// Sorted entry names of a folder (at most `max`; never a network/FUSE folder)
    pub fn names(&self, abs: &str, max: usize) -> Vec<String> {
        let Some(rd) = fsutil::read_dir_local(self.p(abs)) else { return Vec::new() };
        let mut v: Vec<String> = rd.flatten().take(max).map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    }

    /// Integer value of a `/proc/sys` entry (`rel` below `/proc/sys`, e.g. `net/ipv4/ip_forward`)
    pub fn sys(&self, rel: &str) -> Option<i64> {
        self.text(&format!("/proc/sys/{rel}"), 64)?.trim().parse::<i64>().ok()
    }
}

pub fn hint(check: &'static str, title: impl Into<String>, path: impl Into<String>, why: &str, fix: &str, warn: &str) -> Hit {
    let detail = format!("{why}\nFix: {fix}\nPossible side effect: {warn}\nIf this is intended: mark it as intended in the control center (it then stays visible but is no longer listed as open).");
    Hit { cat: Category::Hardening, sev: Severity::Info, check, title: title.into(), path: path.into(), detail }
}

/// Active (non-empty, non-comment) lines of a configuration text
pub fn active_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(';'))
}

/// Editor backups and package leftovers are not configuration
pub fn backup_name(n: &str) -> bool {
    n.ends_with('~') || [".bak", ".orig", ".save", ".swp", ".rpmnew", ".rpmsave", ".rpmorig", ".dpkg-old", ".dpkg-dist", ".dpkg-new", ".disabled", ".old"].iter().any(|s| n.ends_with(s))
}

// ---------------------------------------------------------------- kernel parameters

/// Sources that configure `net.ipv4.ip_forward = 1` on purpose (sysctl files, ufw)
fn ip_forward_configured(e: &Env) -> bool {
    let mut files: Vec<String> = vec!["/etc/sysctl.conf".into(), "/etc/ufw/sysctl.conf".into()];
    for d in ["/etc/sysctl.d", "/usr/lib/sysctl.d", "/lib/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d"] {
        files.extend(e.names(d, 100).into_iter().filter(|n| n.ends_with(".conf")).map(|n| format!("{d}/{n}")));
    }
    files.iter().filter_map(|f| e.conf(f)).any(|t| {
        active_lines(&t).any(|l| {
            let Some((k, v)) = l.split_once('=') else { return false };
            let k = k.trim().trim_start_matches('-').replace('/', ".");
            k == "net.ipv4.ip_forward" && v.trim() == "1"
        })
    })
}

/// Why forwarding is expected on this host: container engine, VPN, hypervisor or Kubernetes found; `None`: nothing found
fn forwarding_context(e: &Env) -> Option<&'static str> {
    const PATHS: &[(&str, &str)] = &[
        ("/var/lib/docker", "Docker"), ("/etc/docker", "Docker"), ("/var/run/docker.sock", "Docker"), ("/run/docker.sock", "Docker"),
        ("/var/lib/containerd", "containerd"), ("/etc/containerd", "containerd"), ("/var/lib/containers", "Podman"), ("/etc/containers", "Podman"),
        ("/var/lib/kubelet", "Kubernetes"), ("/etc/kubernetes", "Kubernetes"), ("/var/lib/rancher", "Rancher"), ("/etc/rancher", "Rancher"),
        ("/var/lib/lxc", "LXC"), ("/etc/lxc", "LXC"), ("/var/lib/lxd", "LXD"), ("/var/snap/lxd", "LXD"), ("/etc/libvirt", "libvirt"), ("/var/lib/libvirt", "libvirt"),
        ("/etc/wireguard", "WireGuard"), ("/etc/openvpn", "OpenVPN"), ("/etc/ipsec.conf", "IPsec"), ("/etc/swanctl", "IPsec"), ("/etc/strongswan.conf", "IPsec"),
        ("/etc/xl2tpd", "L2TP"), ("/etc/pptpd.conf", "PPTP"), ("/var/lib/tailscale", "Tailscale"), ("/var/lib/zerotier-one", "ZeroTier"),
        ("/etc/shorewall", "Shorewall"), ("/etc/pve", "Proxmox"),
    ];
    if let Some((_, name)) = PATHS.iter().find(|(p, _)| e.exists(p)) {
        return Some(name);
    }
    const IFACES: &[&str] = &["docker", "br-", "veth", "wg", "tun", "tap", "virbr", "cni", "flannel", "cali", "weave", "lxcbr", "lxdbr", "tailscale", "zt", "ppp", "ovpn", "vmbr", "kube", "cilium"];
    if e.names("/sys/class/net", 200).iter().any(|n| IFACES.iter().any(|p| n.starts_with(p))) {
        return Some("virtual network interfaces");
    }
    None
}

/// Kernel parameters that are weak: only judged on a real host (inside a container the values belong to the host)
pub fn kernel(e: &Env) -> Vec<Hit> {
    let mut out = Vec::new();
    if !e.is_dir("/proc/sys/kernel") || protect::in_container(&e.root) {
        return out;
    }
    let fwd = e.sys("net/ipv4/ip_forward");
    let forwarding = fwd == Some(1);

    // reverse path filter: off for all and default and for every real interface (a router with asymmetric routing is excluded)
    if !forwarding && e.sys("net/ipv4/conf/all/rp_filter") == Some(0) && e.sys("net/ipv4/conf/default/rp_filter") == Some(0) {
        let real: Vec<String> = e.names("/proc/sys/net/ipv4/conf", 64).into_iter().filter(|n| !matches!(n.as_str(), "all" | "default" | "lo")).collect();
        if !real.is_empty() && real.iter().all(|n| e.sys(&format!("net/ipv4/conf/{n}/rp_filter")).unwrap_or(0) == 0) {
            out.push(hint("hint_sysctl_rp_filter", "Reverse-path filtering is off (rp_filter = 0)", "/proc/sys/net/ipv4/conf/all/rp_filter",
                "The kernel does not check whether a packet could really come from the interface it arrived on, so packets with forged sender addresses (spoofing, reflection) are accepted.",
                "net.ipv4.conf.all.rp_filter = 1 and net.ipv4.conf.default.rp_filter = 1 (in /etc/sysctl.d/99-hardening.conf, then sysctl --system); 2 (loose) if replies may leave through another interface.",
                "with asymmetric routing (several uplinks, answers leave through another interface than the request came in) or policy routing, strict filtering drops legitimate traffic; use 2 there."));
        }
    }
    // ICMP redirects / source routing accepted
    let redirects = e.sys("net/ipv4/conf/all/accept_redirects") == Some(1) && !forwarding;
    let source = e.sys("net/ipv4/conf/all/accept_source_route") == Some(1);
    if redirects || source {
        let what = match (redirects, source) {
            (true, true) => "ICMP redirects and source-routed packets are accepted",
            (true, false) => "ICMP redirects are accepted",
            _ => "Source-routed packets are accepted",
        };
        out.push(hint("hint_sysctl_redirects", "The kernel accepts ICMP redirects or source-routed packets", "/proc/sys/net/ipv4/conf/all",
            &format!("{what}. A host on the same network can change the routing table of this server with a forged ICMP redirect, or steer packets along a path of its choice (source routing), and so redirect traffic."),
            "net.ipv4.conf.all.accept_redirects = 0, net.ipv4.conf.default.accept_redirects = 0, net.ipv4.conf.all.accept_source_route = 0 (and the same for default; ipv6: net.ipv6.conf.all.accept_redirects = 0).",
            "networks that rely on ICMP redirects for routing (rare, some cloud or lab set-ups) lose that route; the default gateway keeps working."));
    }
    if e.sys("net/ipv4/tcp_syncookies") == Some(0) {
        out.push(hint("hint_sysctl_syncookies", "SYN cookies are off (tcp_syncookies = 0)", "/proc/sys/net/ipv4/tcp_syncookies",
            "Under a SYN flood the connection queue fills up and the web server no longer accepts new visitors; SYN cookies keep it answering.",
            "net.ipv4.tcp_syncookies = 1 (sysctl --system).",
            "with cookies active, TCP options such as large windows may be lost for connections made while the queue is full; normal traffic is not affected."));
    }
    if e.sys("kernel/kptr_restrict") == Some(0) {
        out.push(hint("hint_sysctl_kptr", "Kernel addresses are visible to every user (kptr_restrict = 0)", "/proc/sys/kernel/kptr_restrict",
            "Kernel pointers in /proc/kallsyms and similar files help an attacker who already runs code (for example through a web shell) to exploit kernel flaws.",
            "kernel.kptr_restrict = 1 (2 hides them from root as well).",
            "profilers and debuggers (perf, systemtap, crash dump tools) then show no kernel symbols for normal users."));
    }
    if e.sys("kernel/dmesg_restrict") == Some(0) {
        out.push(hint("hint_sysctl_dmesg", "The kernel log is readable by every user (dmesg_restrict = 0)", "/proc/sys/kernel/dmesg_restrict",
            "The kernel ring buffer contains addresses, hardware and driver details that help to prepare a kernel attack.",
            "kernel.dmesg_restrict = 1.",
            "monitoring scripts that run dmesg as a normal user no longer see the log (run them as root or with the adm/systemd-journal group)."));
    }
    if e.sys("kernel/yama/ptrace_scope") == Some(0) {
        out.push(hint("hint_sysctl_ptrace", "Every process may inspect other processes of the same user (ptrace_scope = 0)", "/proc/sys/kernel/yama/ptrace_scope",
            "A web shell running as the web server user can attach to the PHP or web server processes of that user and read their memory (session data, keys).",
            "kernel.yama.ptrace_scope = 1 (only a parent may trace its child).",
            "gdb -p, strace -p and similar tools then only work as root (or with sudo); crash handlers that attach to a running process are affected."));
    }
    if e.sys("fs/suid_dumpable") == Some(1) {
        out.push(hint("hint_sysctl_suid_dump", "Programs with elevated rights may write readable core dumps (suid_dumpable = 1)", "/proc/sys/fs/suid_dumpable",
            "A crashing setuid program can leave a core dump with passwords or keys that other users can read.",
            "fs.suid_dumpable = 0 (or 2: dumps readable by root only).",
            "debugging crashes of setuid programs gets harder; normal operation is not affected."));
    }
    let sym = e.sys("fs/protected_symlinks");
    let hard = e.sys("fs/protected_hardlinks");
    if sym == Some(0) || hard == Some(0) {
        out.push(hint("hint_sysctl_links", "Link protection in shared folders is off (protected_symlinks / protected_hardlinks)", "/proc/sys/fs/protected_symlinks",
            "Without it a user can plant a link in /tmp that makes a privileged program write to or read from a file of the attacker's choice.",
            "fs.protected_symlinks = 1 and fs.protected_hardlinks = 1.",
            "very old scripts that follow links owned by other users in sticky folders (/tmp) fail with 'permission denied'."));
    }
    if forwarding && !ip_forward_configured(e) {
        // forwarding is expected where a container engine, VPN or hypervisor is found: no hint there
        if forwarding_context(e).is_none() {
            out.push(hint("hint_sysctl_ip_forward", "The server forwards network packets (ip_forward = 1) without a known reason", "/proc/sys/net/ipv4/ip_forward",
                "A web server normally does not route traffic. Forwarding turns a compromised or misconfigured server into a gateway into the internal network.",
                "net.ipv4.ip_forward = 0 (and remove the setting from /etc/sysctl.conf or /etc/sysctl.d if it is set there).",
                "Docker, Kubernetes, VPN servers (WireGuard, OpenVPN, IPsec), virtual machine hosts and NAT routers need forwarding – if one of them runs here (or starts later), do not change this."));
        }
    }
    if let Some(v) = e.sys("kernel/randomize_va_space") {
        if v < 2 {
            out.push(hint("hint_sysctl_aslr", format!("Address space randomisation is reduced (randomize_va_space = {v})"), "/proc/sys/kernel/randomize_va_space",
                "ASLR makes memory-corruption attacks on the web server, PHP and the database much harder; with 0 or 1 parts of the memory layout are predictable.",
                "kernel.randomize_va_space = 2 (the default of all distributions).",
                "none in normal operation; only some old debugging set-ups switch ASLR off on purpose."));
        }
    }
    out
}

// ---------------------------------------------------------------- mounts and shared folders

/// Mount of a path per mountinfo: (mount point, file system type, per-mount options). Longest mount point wins.
pub fn mount_of(mountinfo: &str, path: &str) -> Option<(String, String, Vec<String>)> {
    let mut best: Option<(String, String, Vec<String>)> = None;
    for l in mountinfo.lines() {
        let Some((pre, post)) = l.split_once(" - ") else { continue };
        let f: Vec<&str> = pre.split_whitespace().collect();
        let (Some(mp), Some(opts)) = (f.get(4), f.get(5)) else { continue };
        let mp = mp.replace("\\040", " ");
        let under = *mp == *"/" || path == mp || path.starts_with(&format!("{}/", mp.trim_end_matches('/')));
        if !under {
            continue;
        }
        if best.as_ref().map_or(true, |b| mp.len() >= b.0.len()) {
            let fstype = post.split_whitespace().next().unwrap_or("").to_string();
            best = Some((mp, fstype, opts.split(',').map(str::to_string).collect()));
        }
    }
    best
}

/// `/tmp`, `/var/tmp`, `/dev/shm` mounted without `noexec`
pub fn tmp_mount(e: &Env) -> Vec<Hit> {
    if protect::in_container(&e.root) {
        return Vec::new();
    }
    let Some(mi) = e.text("/proc/self/mountinfo", MOUNTINFO_MAX) else { return Vec::new() };
    let mut open: Vec<&str> = Vec::new();
    for dir in ["/tmp", "/var/tmp", "/dev/shm"] {
        if !e.is_dir(dir) {
            continue;
        }
        let Some((_, fstype, opts)) = mount_of(&mi, dir) else { continue };
        if fsutil::network_fstype(&fstype) {
            return Vec::new(); // never judge (or touch) a network file system
        }
        if !opts.iter().any(|o| o == "noexec") {
            open.push(dir);
        }
    }
    if open.is_empty() {
        return Vec::new();
    }
    vec![hint("hint_tmp_mount", format!("Temporary folders allow running programs: {}", open.join(", ")), open[0],
        "A web shell or an exploit usually stores its program in /tmp, /var/tmp or /dev/shm and starts it from there; a mount with noexec (and nosuid, nodev) stops that step.",
        "mount /tmp as its own file system with noexec,nosuid,nodev (systemd: enable tmp.mount; otherwise a tmpfs line in /etc/fstab: tmpfs /tmp tmpfs defaults,noexec,nosuid,nodev 0 0), the same for /dev/shm; set PHP's upload_tmp_dir and session.save_path to a folder that allows it if needed.",
        "installers and package scripts that run programs from /tmp (some apt/yum post-install steps, vendor installers, Java libraries unpacked into /tmp such as OpenSearch/Elasticsearch, npm/composer build scripts) fail; test with a normal update first or point TMPDIR elsewhere.")]
}

/// Fixed shared folders that everybody may write to but that lack the sticky bit
pub fn tmp_sticky(e: &Env) -> Vec<Hit> {
    let mut bad: Vec<String> = Vec::new();
    for d in ["/tmp", "/var/tmp", "/dev/shm", "/var/lib/php/sessions", "/var/lib/php5", "/run/lock", "/var/lock", "/var/spool/cron/crontabs"] {
        let p = e.p(d);
        if fsutil::is_network_path(Path::new(&p)) {
            continue;
        }
        let Ok(m) = std::fs::symlink_metadata(&p) else { continue };
        if !m.is_dir() {
            continue; // a symlink (/var/lock -> /run/lock) is judged at its target
        }
        let mode = m.mode() & 0o7777;
        if mode & 0o002 != 0 && mode & 0o1000 == 0 {
            bad.push(format!("{d} ({mode:04o})"));
        }
    }
    if bad.is_empty() {
        return Vec::new();
    }
    vec![hint("hint_tmp_sticky", format!("Shared folders without the sticky bit: {}", bad.join(", ")), bad[0].split(' ').next().unwrap_or("/tmp"),
        "Everybody may write in these folders; without the sticky bit everybody may also delete or rename the files of others – a local attacker can replace the temporary files or sessions of the web server.",
        "chmod +t <folder> (for /tmp and /var/tmp: chmod 1777).",
        "none for normal operation; a program that on purpose removes files of other users from this folder would stop doing so.")]
}

// ---------------------------------------------------------------- logging

/// systemd-journald keeps the log in memory only and no classic syslog file exists: the log is gone after a reboot or a break-in
pub fn journal_volatile(e: &Env) -> Vec<Hit> {
    if !e.is_dir("/run/systemd/system") || protect::in_container(&e.root) {
        return Vec::new();
    }
    let mut storage = String::new();
    let mut files = vec!["/etc/systemd/journald.conf".to_string()];
    files.extend(e.names("/etc/systemd/journald.conf.d", 50).into_iter().filter(|n| n.ends_with(".conf")).map(|n| format!("/etc/systemd/journald.conf.d/{n}")));
    for f in &files {
        if let Some(t) = e.conf(f) {
            for l in active_lines(&t) {
                if let Some((k, v)) = l.split_once('=') {
                    if k.trim() == "Storage" {
                        storage = v.trim().to_ascii_lowercase();
                    }
                }
            }
        }
    }
    let classic = ["/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/messages"].iter().any(|f| e.size(f).unwrap_or(0) > 0);
    if classic {
        return Vec::new();
    }
    let persistent = storage == "persistent" || (storage != "volatile" && storage != "none" && e.is_dir("/var/log/journal"));
    if persistent {
        return Vec::new();
    }
    vec![hint("hint_journal_volatile", "The system log is kept in memory only and is lost at every reboot", "/etc/systemd/journald.conf",
        "journald stores the log below /run (memory) because /var/log/journal does not exist, and no syslog daemon writes files. After a restart – or after an intruder reboots the server – the evidence of logins and errors is gone.",
        "mkdir -p /var/log/journal && systemd-tmpfiles --create --prefix /var/log/journal && systemctl restart systemd-journald (or Storage=persistent in /etc/systemd/journald.conf); limit the size with SystemMaxUse=.",
        "the persistent journal uses disk space (default: up to 10 % of the file system, at most 4 GB); set SystemMaxUse= on small disks.")]
}

/// auditd is installed but has no rules (it then records almost nothing)
pub fn audit_no_rules(e: &Env) -> Vec<Hit> {
    if !["/sbin/auditd", "/usr/sbin/auditd"].iter().any(|p| e.exists(p)) || !e.is_dir("/etc/audit") {
        return Vec::new();
    }
    let mut files: Vec<String> = e.names("/etc/audit/rules.d", 100).into_iter().filter(|n| n.ends_with(".rules")).map(|n| format!("/etc/audit/rules.d/{n}")).collect();
    files.push("/etc/audit/audit.rules".into());
    let mut any_file = false;
    for f in &files {
        let Some(t) = e.conf(f) else { continue };
        any_file = true;
        let real = active_lines(&t).any(|l| {
            let first = l.split_whitespace().next().unwrap_or("");
            // option lines (-D delete all, -b buffer, -f failure mode, -e enable, -r rate, --backlog_wait_time …) are not rules
            !matches!(first, "-D" | "-b" | "-f" | "-e" | "-r" | "-i" | "-c" | "-s" | "-v") && !first.starts_with("--")
        });
        if real {
            return Vec::new();
        }
    }
    if !any_file {
        return Vec::new();
    }
    vec![hint("hint_audit_norules", "auditd is installed but has no audit rules", "/etc/audit/rules.d",
        "Without rules the audit daemon records hardly anything: changes to /etc/passwd, sudoers, SSH keys, logins and program starts are not logged, so a break-in leaves no trail.",
        "add rules to /etc/audit/rules.d/*.rules (for example watches on /etc/passwd, /etc/shadow, /etc/sudoers, /etc/ssh/sshd_config and the web root) and run augenrules --load.",
        "many rules (especially program execution logging) cost CPU and disk on a busy server and fill /var/log/audit; keep the rule set small and rotate the logs. '-e 2' locks the rules until the next reboot.")]
}

/// A web server writes big access logs and nothing rotates them
pub fn logrotate_missing(e: &Env) -> Vec<Hit> {
    if ["/usr/sbin/logrotate", "/usr/bin/logrotate", "/sbin/logrotate"].iter().any(|p| e.exists(p)) || e.exists("/etc/logrotate.conf") {
        return Vec::new();
    }
    let mut big: Vec<String> = Vec::new();
    for f in ["/var/log/nginx/access.log", "/var/log/nginx/error.log", "/var/log/apache2/access.log", "/var/log/apache2/error.log", "/var/log/httpd/access_log", "/var/log/httpd/error_log", "/var/log/lighttpd/access.log"] {
        if e.size(f).unwrap_or(0) > 100 << 20 {
            big.push(f.to_string());
        }
    }
    if big.is_empty() {
        return Vec::new();
    }
    vec![hint("hint_logrotate_missing", "Web server logs grow without limit: logrotate is not installed", big[0].clone(),
        "A log of more than 100 MB exists and no log rotation is installed. The log grows until the disk is full – then the web server, the database and mail stop working.",
        "install logrotate (apt install logrotate / dnf install logrotate / zypper install logrotate / apk add logrotate) and check that /etc/logrotate.d has a rule for the web server, or rotate with a different tool.",
        "the first rotation of a very large log takes some time and I/O; reload the web server (the packages' logrotate scripts do) so that it reopens the log.")]
}

// ---------------------------------------------------------------- services

/// Names of enabled services (systemd `*.wants` links, OpenRC runlevels, SysV `rc?.d` links)
pub fn enabled_units(e: &Env) -> HashSet<String> {
    let mut set = HashSet::new();
    for d in e.names("/etc/systemd/system", MAX_ENTRIES).into_iter().filter(|n| n.ends_with(".wants") || n.ends_with(".requires")).take(80) {
        for n in e.names(&format!("/etc/systemd/system/{d}"), MAX_ENTRIES) {
            set.insert(n);
        }
    }
    for d in e.names("/etc/runlevels", 20) {
        for n in e.names(&format!("/etc/runlevels/{d}"), MAX_ENTRIES) {
            set.insert(n);
        }
    }
    for lvl in 2..=5 {
        for n in e.names(&format!("/etc/rc{lvl}.d"), MAX_ENTRIES) {
            if let Some(rest) = n.strip_prefix('S') {
                set.insert(rest.trim_start_matches(|c: char| c.is_ascii_digit()).to_string());
            }
        }
    }
    set
}

const LEGACY_INET: &[&str] = &["telnet", "shell", "login", "exec", "rsh", "rlogin", "rexec", "tftp", "talk", "ntalk", "finger", "echo", "discard", "daytime", "chargen", "time"];
const LEGACY_UNITS: &[&str] = &["telnet.socket", "telnetd.service", "rsh.socket", "rlogin.socket", "rexec.socket", "tftp.socket", "tftpd-hpa.service", "atftpd.service", "ypserv.service", "talk.socket", "ntalk.socket"];

/// telnet, rsh, tftp, finger, … switched on through inetd/xinetd or a systemd unit
pub fn legacy_inetd(e: &Env) -> Vec<Hit> {
    let mut found: Vec<String> = Vec::new();
    if let Some(t) = e.conf("/etc/inetd.conf") {
        for l in active_lines(&t) {
            let svc = l.split_whitespace().next().unwrap_or("");
            let svc = svc.rsplit(':').next().unwrap_or(svc);
            if LEGACY_INET.contains(&svc) {
                found.push(format!("{svc} (inetd)"));
            }
        }
    }
    for n in e.names("/etc/xinetd.d", 100) {
        if backup_name(&n) {
            continue;
        }
        let Some(t) = e.conf(&format!("/etc/xinetd.d/{n}")) else { continue };
        let mut cur: Option<&str> = None;
        let mut disabled = false;
        let flush = |cur: &mut Option<&str>, disabled: bool, found: &mut Vec<String>| {
            if let Some(s) = cur.take() {
                if !disabled && LEGACY_INET.contains(&s) {
                    found.push(format!("{s} (xinetd)"));
                }
            }
        };
        for l in active_lines(&t) {
            let mut w = l.split_whitespace();
            if w.next() == Some("service") {
                flush(&mut cur, disabled, &mut found);
                cur = w.next();
                disabled = false;
            } else if let Some((k, v)) = l.split_once('=') {
                if k.trim() == "disable" && v.trim().eq_ignore_ascii_case("yes") {
                    disabled = true;
                }
            }
        }
        flush(&mut cur, disabled, &mut found);
    }
    let en = enabled_units(e);
    for u in LEGACY_UNITS {
        if en.contains(*u) {
            found.push(format!("{u} (enabled)"));
        }
    }
    found.sort();
    found.dedup();
    if found.is_empty() {
        return Vec::new();
    }
    vec![hint("hint_legacy_inetd", format!("Legacy network service switched on: {}", found.iter().take(4).cloned().collect::<Vec<_>>().join(", ")), "/etc/inetd.conf",
        "telnet, rsh/rlogin, tftp, finger and the small inetd services send passwords and data in clear text or without any login; they are a way in even when the firewall hides them today.",
        "disable the unit (systemctl disable --now <unit>), set 'disable = yes' in the xinetd file or comment the line in /etc/inetd.conf; use SSH/SFTP instead.",
        "scripts, old devices or network boot (tftp for PXE) that still talk to this service stop working – check who uses it first.")]
}

/// A desktop-style service is enabled on a server: avahi, cups, bluetooth, rpcbind without NFS
pub fn unneeded_service(e: &Env) -> Vec<Hit> {
    // a desktop system (graphical default target) needs them
    if std::fs::read_link(e.p("/etc/systemd/system/default.target")).map(|t| t.to_string_lossy().contains("graphical")).unwrap_or(false) {
        return Vec::new();
    }
    let en = enabled_units(e);
    let nfs_used = e.conf("/etc/exports").map(|t| active_lines(&t).next().is_some()).unwrap_or(false)
        || e.conf("/etc/fstab").map(|t| active_lines(&t).any(|l| l.split_whitespace().nth(2).is_some_and(|t| t.starts_with("nfs")))).unwrap_or(false)
        || e.text("/proc/self/mountinfo", MOUNTINFO_MAX).map(|t| t.lines().any(|l| l.contains(" - nfs"))).unwrap_or(false)
        || e.exists("/etc/idmapd.conf") && e.exists("/etc/nfs.conf");
    let mut found: Vec<&str> = Vec::new();
    for (names, label, needs_no_nfs) in [
        (&["avahi-daemon.service", "avahi-daemon.socket", "avahi-daemon"][..], "avahi-daemon", false),
        (&["cups.service", "cups.socket", "cups.path", "cups-browsed.service", "cupsd"][..], "cups", false),
        (&["bluetooth.service", "bluetooth"][..], "bluetooth", false),
        (&["rpcbind.service", "rpcbind.socket", "rpcbind"][..], "rpcbind", true),
    ] {
        if names.iter().any(|n| en.contains(*n)) && !(needs_no_nfs && nfs_used) {
            found.push(label);
        }
    }
    if found.is_empty() {
        return Vec::new();
    }
    vec![hint("hint_unneeded_service", format!("Services a web server does not need are enabled: {}", found.join(", ")), "/etc/systemd/system",
        "avahi announces the server on the network (mDNS), cups and cups-browsed accept print jobs and have had remote code execution flaws, bluetooth and rpcbind open more doors than a web server uses. Every running service is attack surface.",
        "systemctl disable --now <service> (and <service>.socket); remove the package if nothing needs it.",
        "avahi: .local name resolution and service discovery stop; cups: printing from this server stops; rpcbind: NFS and NIS (not used here: no NFS mounts or exports found).")]
}

// ---------------------------------------------------------------- accounts

/// Entries of /etc/passwd: (name, uid, home, shell)
pub fn passwd(e: &Env) -> Vec<(String, u32, String, String)> {
    let Some(t) = e.text("/etc/passwd", 2 << 20) else { return Vec::new() };
    t.lines()
        .take(20_000)
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 7 {
                return None;
            }
            Some((f[0].to_string(), f[2].parse().ok()?, f[5].to_string(), f[6].to_string()))
        })
        .collect()
}

fn login_shell(s: &str) -> bool {
    !(s.is_empty() || s.ends_with("/nologin") || s.ends_with("/false") || s.ends_with("/sync") || s.ends_with("/shutdown") || s.ends_with("/halt") || s == "/bin/sync")
}

/// `.rhosts`/`.shosts`/`hosts.equiv` (host based trust) and home folders other users can read or write
pub fn rhosts(e: &Env) -> Vec<Hit> {
    let mut found: Vec<String> = Vec::new();
    for f in ["/etc/hosts.equiv", "/etc/shosts.equiv"] {
        if e.conf(f).map(|t| active_lines(&t).next().is_some()).unwrap_or(false) {
            found.push(f.to_string());
        }
    }
    let users = passwd(e);
    let mut checked = 0;
    for (_, _, home, shell) in &users {
        if !login_shell(shell) || !home.starts_with('/') || home.len() < 2 || checked >= 5000 {
            continue;
        }
        checked += 1;
        for f in [".rhosts", ".shosts"] {
            let p = format!("{home}/{f}");
            if e.size(&p).unwrap_or(0) > 0 && found.len() < 20 {
                found.push(p);
            }
        }
    }
    if found.is_empty() {
        return Vec::new();
    }
    vec![hint("hint_rhosts", format!("Host based trust files exist: {}", found.iter().take(3).cloned().collect::<Vec<_>>().join(", ")), found[0].clone(),
        "hosts.equiv, .rhosts and .shosts let other machines log in without a password for the named users – a relic of rsh that anybody who can fake a host name or take over one machine can use.",
        "remove the files (or empty them); use SSH keys and authorized_keys instead.",
        "old backup or cluster set-ups that rely on rsh/rcp trust or on SSH host based authentication stop working; check which jobs use them.")]
}

/// Home folders of login users that other users can read or write (folders with a web document root are left out)
pub fn home_perms(e: &Env) -> Vec<Hit> {
    let mut bad: Vec<String> = Vec::new();
    let mut n = 0;
    for (name, uid, home, shell) in passwd(e) {
        let human = (uid >= 1000 && uid < 60000) || uid == 0;
        if !human || !login_shell(&shell) || !home.starts_with('/') || home.len() < 2 || n >= 5000 {
            continue;
        }
        n += 1;
        let p = e.p(&home);
        if fsutil::is_network_path(Path::new(&p)) {
            continue; // autofs/NFS homes are never touched
        }
        let Ok(m) = std::fs::symlink_metadata(&p) else { continue };
        if !m.is_dir() {
            continue;
        }
        let mode = m.mode() & 0o7777;
        // other users may list/read (r) or change (w) – execute alone (0711) is what web hosting set-ups need
        if mode & 0o006 == 0 {
            continue;
        }
        if ["public_html", "httpdocs", "www", "htdocs", "html", "web", "domains"].iter().any(|d| e.is_dir(&format!("{home}/{d}"))) {
            continue;
        }
        if bad.len() < 10 {
            bad.push(format!("{home} ({mode:04o}, {name})"));
        }
    }
    if bad.is_empty() {
        return Vec::new();
    }
    vec![hint("hint_home_perms", format!("Home folders can be read by other users: {}", bad.iter().take(3).cloned().collect::<Vec<_>>().join(", ")), bad[0].split(' ').next().unwrap_or("/home"),
        "Another account on the server – for example a web shell running as the web server user – can list and read the files of these users: notes, scripts with passwords, SSH config, shell history.",
        "chmod 750 <home> (or 700), and make the web server group the owner group only where it must read something.",
        "web servers, backup or sync jobs that run as another user and read the home folder (public_html outside, mail folders, shared uploads) lose access; give them access with a group or ACL instead.")]
}

// ---------------------------------------------------------------- package sources

fn truthy_off(v: &str) -> bool {
    matches!(v.trim().trim_matches('"').to_ascii_lowercase().as_str(), "0" | "off" | "no" | "false")
}

/// Package signature checks switched off (apt, dnf/yum, zypper, pacman)
pub fn pkg_unsigned(e: &Env) -> Vec<Hit> {
    let mut found: Vec<(String, String)> = Vec::new(); // (file, what)
    // apt
    let mut apt_files = vec!["/etc/apt/apt.conf".to_string()];
    apt_files.extend(e.names("/etc/apt/apt.conf.d", 100).into_iter().filter(|n| !backup_name(n)).map(|n| format!("/etc/apt/apt.conf.d/{n}")));
    for f in &apt_files {
        let Some(t) = e.conf(f) else { continue };
        for l in active_lines(&t) {
            // apt.conf comments: `//` and `/* … */`
            if l.starts_with("//") || l.starts_with("/*") || l.starts_with('*') {
                continue;
            }
            let low = l.to_ascii_lowercase();
            let on = low.contains("\"true\"") || low.contains(" true") || low.contains("\"1\"") || low.contains("\"yes\"");
            if on && (low.contains("allowunauthenticated") || low.contains("allowinsecurerepositories") || low.contains("allowdowngradetoinsecurerepositories")) {
                found.push((f.clone(), "apt accepts unsigned packages or repositories".into()));
                break;
            }
        }
    }
    let mut apt_src = vec!["/etc/apt/sources.list".to_string()];
    apt_src.extend(e.names("/etc/apt/sources.list.d", 100).into_iter().filter(|n| (n.ends_with(".list") || n.ends_with(".sources")) && !backup_name(n)).map(|n| format!("/etc/apt/sources.list.d/{n}")));
    for f in &apt_src {
        let Some(t) = e.conf(f) else { continue };
        let hit_line = active_lines(&t).any(|l| {
            let low = l.to_ascii_lowercase().replace(' ', "");
            (low.contains("trusted=yes") || low.starts_with("trusted:yes")) && !low.contains("file:") && !low.contains("copy:")
        });
        if hit_line {
            found.push((f.clone(), "apt repository marked trusted=yes (no signature check)".into()));
        }
    }
    // dnf / yum / zypper repo files
    for f in ["/etc/yum.conf", "/etc/dnf/dnf.conf"] {
        if let Some(t) = e.conf(f) {
            let mut in_main = false;
            for l in active_lines(&t) {
                if l.starts_with('[') {
                    in_main = l == "[main]";
                } else if in_main {
                    if let Some((k, v)) = l.split_once('=') {
                        if k.trim() == "gpgcheck" && truthy_off(v) {
                            found.push((f.to_string(), "the global gpgcheck is off".into()));
                        }
                    }
                }
            }
        }
    }
    for dir in ["/etc/yum.repos.d", "/etc/zypp/repos.d"] {
        for n in e.names(dir, 200).into_iter().filter(|n| n.ends_with(".repo") && !backup_name(n)) {
            let path = format!("{dir}/{n}");
            let Some(t) = e.conf(&path) else { continue };
            let mut sec_off = false;
            let mut enabled = true;
            let mut local = false;
            let flush = |off: bool, en: bool, loc: bool, found: &mut Vec<(String, String)>| {
                if off && en && !loc {
                    found.push((path.clone(), "a repository has gpgcheck=0".into()));
                }
            };
            let mut first = true;
            for l in active_lines(&t) {
                if l.starts_with('[') {
                    if !first {
                        flush(sec_off, enabled, local, &mut found);
                    }
                    first = false;
                    sec_off = false;
                    enabled = true;
                    local = false;
                } else if let Some((k, v)) = l.split_once('=') {
                    match k.trim() {
                        "gpgcheck" => sec_off = truthy_off(v),
                        "enabled" => enabled = !truthy_off(v),
                        "baseurl" | "mirrorlist" | "metalink" => local |= v.trim().starts_with("file:") || v.trim().starts_with('/'),
                        _ => {}
                    }
                }
            }
            if !first {
                flush(sec_off, enabled, local, &mut found);
            }
        }
    }
    if let Some(t) = e.conf("/etc/zypp/zypp.conf") {
        if active_lines(&t).any(|l| l.split_once('=').is_some_and(|(k, v)| k.trim() == "gpgcheck" && truthy_off(v))) {
            found.push(("/etc/zypp/zypp.conf".into(), "the global gpgcheck is off".into()));
        }
    }
    if let Some(t) = e.conf("/etc/pacman.conf") {
        if active_lines(&t).any(|l| l.split_once('=').is_some_and(|(k, v)| k.trim() == "SigLevel" && v.split_whitespace().any(|w| w == "Never"))) {
            found.push(("/etc/pacman.conf".into(), "pacman SigLevel is Never".into()));
        }
    }
    if found.is_empty() {
        return Vec::new();
    }
    found.sort();
    found.dedup();
    let first = found[0].clone();
    vec![hint("hint_pkg_unsigned", "Package signatures are not checked", first.0.clone(),
        format!("The package manager installs software without checking its signature ({}; {} place(s)). Whoever can tamper with the download (compromised mirror, network attacker) can bring a modified package onto the server.", first.1, found.len()).as_str(),
        "switch the check on (gpgcheck=1 / remove AllowUnauthenticated and [trusted=yes]) and import the repository's signing key (rpm --import <key>; apt: a key file in /etc/apt/keyrings with signed-by=).",
        "a repository whose packages are not signed (self-built, old vendor repositories) can no longer be installed from until it is signed or its key is imported.")]
}

// ---------------------------------------------------------------- entry

/// All hints for the system at `env`
pub fn collect(e: &Env) -> Vec<Hit> {
    let mut v = kernel(e);
    v.extend(tmp_mount(e));
    v.extend(tmp_sticky(e));
    v.extend(journal_volatile(e));
    v.extend(audit_no_rules(e));
    v.extend(logrotate_missing(e));
    v.extend(legacy_inetd(e));
    v.extend(unneeded_service(e));
    v.extend(rhosts(e));
    v.extend(home_perms(e));
    v.extend(pkg_unsigned(e));
    v.extend(crate::hardxcfg::collect(e));
    v
}

pub fn check(ctx: &mut Ctx) {
    let env = Env::new(&ctx.cfg.sysroot);
    let hits = collect(&env);
    let n = hits.len();
    for h in hits {
        ctx.add(h.sev, h.cat, h.check, h.title, Some(h.path), Some(h.detail));
    }
    ctx.stat("hardening_hints", n);
}

#[cfg(test)]
#[path = "hardx_tests.rs"]
pub(crate) mod tests;
