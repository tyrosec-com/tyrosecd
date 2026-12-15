//! M1 (pentest 2026-12-11): `mount`, `nsenter`, `unshare`, `chroot`, `pivot_root` – the tools of a container break-out or of
//! hiding a work area (a tmpfs mounted from a privileged container went unnoticed).
//!
//! `mount` by root is everyday work (fstab, systemd, udisks, container runtimes) and must never alert by itself. Only two
//! narrow contexts count:
//!   (a) `web_user_namespace`: the program is started by a web server (apache2, httpd, nginx, php-fpm, lsphp …) or runs as a
//!       web server account (`www-data`, `nginx` …). A web application does not mount, chroot or switch namespaces.
//!       medium; high for `nsenter` into PID 1 (`-t 1`, `--target 1`, `--target=1`, `/proc/1/ns/…`), block devices,
//!       cgroup/proc/sysfs file systems and bind mounts of the host's `/`, `/proc`, `/sys`, `/dev`.
//!   (b) `host_namespace_entered`: `nsenter` with target PID 1 from anywhere – the one unambiguous way out of a container –
//!       outside package management, configuration management and the container/cluster runtimes themselves. medium.
//! A plain `mount` without arguments only lists the mounts (discovery): no finding here, the discovery rules decide.
//! Everything works on the command line; nothing is read from the host except what the callers already read.

fn base(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or(s)
}

/// Tools of this module
const PROGS: &[&str] = &["mount", "umount", "nsenter", "unshare", "chroot", "pivot_root"];

/// What a command line does
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NsCall {
    pub prog: &'static str,
    /// the strong forms (see module text) – severity high in web context
    pub high: bool,
    /// `nsenter` with target PID 1 (`-t 1` …)
    pub host_pid1: bool,
    /// short English reason for the evidence text and the report key
    pub what: &'static str,
}

/// Wrapper programs in front of the real program (`sudo -u root mount …`, `env X=1 unshare …`, `busybox mount …`)
fn skip_wrappers(t: &[String]) -> usize {
    let mut i = 0;
    while let Some(w) = t.get(i) {
        let w = base(w);
        let valued: &[&str] = match w {
            "sudo" | "doas" => &["-u", "-g", "-h", "-p", "-C", "-D", "-R", "-r", "-t", "-T", "-U"],
            "env" => &["-u", "-C", "-S"],
            "nice" => &["-n"],
            "timeout" => &["-s", "-k"],
            "busybox" | "nohup" | "setsid" => &[],
            _ => return i,
        };
        i += 1;
        while let Some(a) = t.get(i) {
            if a.starts_with('-') && a.len() > 1 {
                i += 1;
                if valued.contains(&a.as_str()) {
                    i += 1;
                }
            } else if w == "env" && a.contains('=') && !a.starts_with('/') {
                i += 1; // VAR=value
            } else if w == "timeout" && a.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                i += 1; // duration
                break;
            } else {
                break;
            }
        }
    }
    i
}

fn pid1(v: &str) -> bool {
    v == "1"
}

/// `/proc/1/ns/mnt`, `/proc/1/root` …: namespace file of the host's init
fn proc1_path(v: &str) -> bool {
    v.starts_with("/proc/1/ns/") || v.starts_with("/proc/1/root") || v.starts_with("/proc/1/cwd")
}

const BLOCK_PREFIX: &[&str] = &["/dev/sd", "/dev/vd", "/dev/xvd", "/dev/hd", "/dev/nvme", "/dev/mapper/", "/dev/disk/", "/dev/loop", "/dev/md", "/dev/dm-", "/dev/mmcblk", "/dev/sr", "/dev/vg", "/dev/ubd"];
const SPECIAL_FS: &[&str] = &["cgroup", "cgroup2", "proc", "sysfs", "debugfs", "securityfs", "binfmt_misc", "devtmpfs", "bpf", "tracefs"];

/// Evaluate a command line (the process's own command line: program first). None = not one of the tools, or a harmless form
/// (`mount` without arguments = list of mounts).
pub fn ns_call(cmdline: &str) -> Option<NsCall> {
    let toks: Vec<String> = cmdline.split_whitespace().map(|t| t.trim_matches(|c| c == '\'' || c == '"').to_string()).filter(|t| !t.is_empty()).collect();
    let start = skip_wrappers(&toks);
    let first = base(toks.get(start)?);
    let prog = *PROGS.iter().find(|p| **p == first)?;
    let args = &toks[start + 1..];
    match prog {
        "nsenter" => {
            let (mut host, mut path) = (false, false);
            let mut it = args.iter().peekable();
            while let Some(a) = it.next() {
                if a == "--" {
                    break; // the command to run follows
                }
                if let Some(v) = a.strip_prefix("--target=") {
                    host |= pid1(v);
                } else if a == "-t" || a == "--target" {
                    host |= it.peek().is_some_and(|v| pid1(v));
                    it.next();
                } else if matches!(a.as_str(), "-S" | "-G" | "--setuid" | "--setgid" | "-w" | "-r") {
                    it.next(); // value of the option
                } else if !a.starts_with('-') {
                    break; // the command to run: its own options are not ours
                } else if a.starts_with("-t") && !a.starts_with("--") && a.len() > 2 {
                    host |= pid1(&a[2..]); // -t1
                } else if a.starts_with('-') && !a.starts_with("--") && a.len() > 2 && a[1..].chars().all(|c| "mutinpUCrwSGZ".contains(c) || c == 'F') {
                    // combined flags without values (`-mui`)
                } else if let Some((_, v)) = a.split_once('=') {
                    path |= a.starts_with("--") && proc1_path(v);
                } else if let Some(v) = a.strip_prefix("-m").or_else(|| a.strip_prefix("-u")).or_else(|| a.strip_prefix("-i")).or_else(|| a.strip_prefix("-n")).or_else(|| a.strip_prefix("-p")) {
                    path |= proc1_path(v); // -m/proc/1/ns/mnt
                }
            }
            Some(NsCall {
                prog: "nsenter",
                high: host || path,
                host_pid1: host,
                what: if host { "enters the namespaces of PID 1 (the host)" } else if path { "enters a namespace file of PID 1" } else { "enters other namespaces" },
            })
        }
        "unshare" => Some(NsCall { prog: "unshare", high: false, host_pid1: false, what: "creates new namespaces" }),
        "pivot_root" => Some(NsCall { prog: "pivot_root", high: false, host_pid1: false, what: "switches the root file system" }),
        "chroot" => args.iter().any(|a| !a.starts_with('-')).then_some(NsCall { prog: "chroot", high: false, host_pid1: false, what: "changes the root directory" }),
        "umount" => args
            .iter()
            .any(|a| !a.starts_with('-') || a == "-a" || a == "--all")
            .then_some(NsCall { prog: "umount", high: false, host_pid1: false, what: "unmounts a file system" }),
        "mount" => mount_call(args),
        _ => None,
    }
}

fn mount_call(args: &[String]) -> Option<NsCall> {
    let (mut pos, mut fstype, mut opts) = (Vec::<&str>::new(), String::new(), String::new());
    let (mut all, mut label, mut bind) = (false, false, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let a = a.as_str();
        match a {
            "-a" | "--all" => all = true,
            "-L" | "-U" | "--label" | "--uuid" => {
                label = true;
                it.next();
            }
            "-t" | "--types" => fstype = it.next().cloned().unwrap_or_default(),
            "-o" | "--options" => opts.push_str(&format!(",{}", it.next().map(String::as_str).unwrap_or(""))),
            "-O" | "--test-opts" | "--source" | "--target" | "-N" | "--namespace" | "-c" => {
                it.next();
            }
            "-B" | "--bind" | "-R" | "--rbind" | "-M" | "--move" => bind = true,
            "--" => {}
            _ if a.starts_with("--types=") => fstype = a["--types=".len()..].to_string(),
            _ if a.starts_with("--options=") => opts.push_str(&format!(",{}", &a["--options=".len()..])),
            _ if a.starts_with("-t") && a.len() > 2 && !a.starts_with("--") => fstype = a[2..].to_string(),
            _ if a.starts_with("-o") && a.len() > 2 && !a.starts_with("--") => opts.push_str(&format!(",{}", &a[2..])),
            _ if a.starts_with("--") || (a.starts_with('-') && a.len() > 1) => {} // -v -n -r -w -l -f -i …
            _ => pos.push(a),
        }
    }
    // no source/target, no -a/-L/-U: the list of mounts (`mount`, `mount -t ext4`, `mount -l`) – discovery, not a mount
    if pos.is_empty() && !all && !label {
        return None;
    }
    bind |= opts.split(',').any(|o| o == "bind" || o == "rbind");
    let fs = fstype.split(',').next().unwrap_or("").trim_start_matches("no");
    let special = SPECIAL_FS.contains(&fstype.as_str()) || SPECIAL_FS.contains(&fs);
    let blockdev = pos.iter().any(|p| BLOCK_PREFIX.iter().any(|b| p.starts_with(b))) || label;
    let host_area = bind && pos.first().is_some_and(|s| matches!(*s, "/" | "/proc" | "/sys" | "/dev") || s.starts_with("/proc/") || s.starts_with("/sys/") || proc1_path(s));
    let (high, what) = if special {
        (true, "mounts a cgroup, proc or system file system")
    } else if host_area {
        (true, "bind-mounts a host area (/, /proc, /sys, /dev)")
    } else if blockdev && !all {
        (true, "mounts a block device")
    } else if fstype == "tmpfs" || fstype == "ramfs" {
        (false, "mounts a memory file system (tmpfs)")
    } else {
        (false, "mounts a file system")
    };
    Some(NsCall { prog: "mount", high, host_pid1: false, what })
}

/// Chain names (from `proc::trusted_chain`: only programs that are system programs of that name) of maintenance and
/// runtime context in which `nsenter -t 1` is the normal way of working: package and configuration management, deployment,
/// and the node-side components of container platforms.
pub fn maintenance_chain(chain: &[String]) -> bool {
    const MAINT: &[&str] = &["ansible", "ansible-playboo", "ansible-playbook", "salt-minion", "salt-call", "puppet", "chef-client", "cloud-init", "cloud-init-loca",
        "kubelet", "dockerd", "containerd", "crio", "snapd", "rke2", "k3s", "k3s-server", "k3s-agent", "nomad", "tyrosecd", "needrestart", "unattended-upgr"];
    chain.iter().skip(1).any(|c| MAINT.contains(&c.as_str()))
}

/// Parent that is a web server (not a script interpreter of a cron job or a build: `php artisan …`, `node build.js` as root)
pub fn web_server_name(c: &str) -> bool {
    const SERVERS: &[&str] = &["apache2", "httpd", "nginx", "php-fpm", "php-cgi", "lsphp", "frankenphp", "uwsgi", "gunicorn", "caddy", "lighttpd", "litespeed", "lshttpd", "unitd"];
    SERVERS.iter().any(|s| c == *s || c.starts_with(&format!("{s}-")) || (*s == "php-fpm" && c.starts_with("php-fpm")) || (*s == "lsphp" && c.starts_with("lsphp")) || (*s == "httpd" && c.starts_with("httpd")))
        || (c.starts_with("php") && c.ends_with("-fpm"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(s: &str) -> Option<NsCall> {
        ns_call(s)
    }

    /// positive: the pentest and the purple-team forms
    #[test]
    fn tools_in_every_form() {
        let m = c("mount -t tmpfs none /tmp/x").unwrap();
        assert_eq!((m.prog, m.high), ("mount", false));
        assert!(m.what.contains("tmpfs"));
        assert_eq!(c("/usr/bin/mount -t tmpfs -o size=64m tmpfs /dev/shm/.w").unwrap().prog, "mount");
        assert_eq!(c("mount --bind /var/www /tmp/w").map(|m| m.high), Some(false));
        assert_eq!(c("mount /mnt/backup").map(|m| (m.prog, m.high)), Some(("mount", false)), "fstab entry");
        assert_eq!(c("mount -a").map(|m| m.high), Some(false));
        assert_eq!(c("umount /mnt/x").map(|m| m.prog), Some("umount"));
        assert_eq!(c("umount -a").map(|m| m.prog), Some("umount"));
        assert_eq!(c("unshare -r").map(|m| m.prog), Some("unshare"));
        assert_eq!(c("unshare --map-root-user --mount sh").map(|m| m.prog), Some("unshare"));
        assert_eq!(c("chroot /mnt/new /bin/sh").map(|m| m.prog), Some("chroot"));
        assert_eq!(c("pivot_root . old").map(|m| m.prog), Some("pivot_root"));
        let n = c("nsenter -t 2345 -m -u sh").unwrap();
        assert_eq!((n.prog, n.high, n.host_pid1), ("nsenter", false, false));
        // wrappers
        assert_eq!(c("sudo -u root mount -t tmpfs none /tmp/x").map(|m| m.prog), Some("mount"));
        assert_eq!(c("env A=1 unshare -r").map(|m| m.prog), Some("unshare"));
        assert_eq!(c("busybox mount -t tmpfs none /tmp/x").map(|m| m.prog), Some("mount"));
        assert_eq!(c("timeout 5 nsenter -t 1 -m sh").map(|m| m.host_pid1), Some(true));
    }

    #[test]
    fn strong_forms_are_high() {
        for x in ["nsenter -t 1 -m -u -i -n -p sh", "nsenter --target 1 --mount --uts --ipc --net --pid sh", "nsenter --target=1 -a", "nsenter -t1 -m sh",
            "/usr/bin/nsenter -t 1 -m -u -i -n -p -- /bin/bash", "sudo nsenter -t 1 -a", "nsenter -mui -t 1 sh"] {
            let n = c(x).unwrap_or_else(|| panic!("{x}"));
            assert!(n.high && n.host_pid1, "{x}");
        }
        for x in ["nsenter --mount=/proc/1/ns/mnt -- sh", "nsenter -m/proc/1/ns/mnt sh"] {
            let n = c(x).unwrap_or_else(|| panic!("{x}"));
            assert!(n.high && !n.host_pid1, "{x}");
        }
        for x in ["mount -t cgroup -o rdma cgroup /tmp/cgrp", "mount -t cgroup2 none /sys/fs/cgroup", "mount -tproc proc /tmp/p", "mount -t sysfs sys /tmp/s",
            "mount /dev/sda1 /mnt", "mount -o ro /dev/mapper/vg-root /mnt/r", "mount -t ext4 /dev/nvme0n1p2 /mnt", "mount -U 1234-ABCD /mnt", "mount -L data /mnt",
            "mount --bind / /tmp/host", "mount -o bind /proc /tmp/p", "mount --rbind /sys /tmp/s", "mount --bind /proc/1/root /tmp/r", "mount -t binfmt_misc none /tmp/b"] {
            let n = c(x).unwrap_or_else(|| panic!("{x}"));
            assert!(n.high, "{x}");
        }
        // an ordinary bind or tmpfs is only medium
        for x in ["mount --bind /srv/data /var/www/data", "mount -t tmpfs tmpfs /tmp/a", "mount -o bind /srv/a /srv/b"] {
            assert!(!c(x).unwrap().high, "{x}");
        }
        assert!(!c("mount /dev/shm").unwrap().high, "/dev/shm is no block device");
    }

    /// negative: listing mounts is discovery, other programs are not these tools
    #[test]
    fn harmless_and_foreign() {
        for x in ["mount", "/usr/bin/mount", "mount -l", "mount -t ext4", "mount -v", "/bin/mount --show-labels", "sudo mount", "umount", "umount -v"] {
            assert!(c(x).is_none(), "{x}");
        }
        for x in ["systemd-mount /dev/sdb1", "udisksctl mount -b /dev/sdb1", "udisksd", "/usr/lib/udisks2/udisksd", "fusermount3 -u /tmp/.mount_x", "mountpoint -q /mnt",
            "findmnt /", "mount.nfs host:/x /mnt", "mount.cifs //h/s /mnt", "ls /proc", "cat /etc/fstab", "sh -c mount -t tmpfs none /x", "php nsenter.php",
            "unshare_helper", "chrootuid", "nsenter-wrapper -t 1", "", "sudo", "sudo -u www-data"] {
            assert!(c(x).is_none(), "{x}");
        }
        assert!(c("chroot").is_none() && c("chroot --help").is_none(), "no directory");
        // a command's own arguments never count as the program
        assert!(c("cp mount /tmp/x").is_none() && c("grep nsenter /var/log/syslog").is_none() && c("vim unshare.c").is_none());
    }

    #[test]
    fn maintenance_and_servers() {
        let ch = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(maintenance_chain(&ch(&["nsenter", "sh", "kubelet", "systemd"])));
        assert!(maintenance_chain(&ch(&["nsenter", "python3", "ansible-playboo", "sshd"])));
        assert!(!maintenance_chain(&ch(&["nsenter", "sh", "bash", "sshd"])));
        assert!(!maintenance_chain(&ch(&["nsenter", "sh", "?kubelet"])), "unverified name");
        assert!(!maintenance_chain(&ch(&["kubelet"])), "the process itself is not its own context");
        for s in ["apache2", "httpd", "nginx", "php-fpm", "php-fpm8.2", "php-fpm7.4", "php8.2-fpm", "php-cgi", "lsphp", "lsphp83", "frankenphp", "caddy", "lighttpd", "gunicorn", "uwsgi"] {
            assert!(web_server_name(s), "{s}");
        }
        for s in ["php", "php8.2", "node", "sh", "bash", "sshd", "cron", "python3", "phpunit", "php-config"] {
            assert!(!web_server_name(s), "{s}");
        }
    }
}
