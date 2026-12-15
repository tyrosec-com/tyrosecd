//! Tests of `hardx` (fixtures: file trees below a temporary folder, used as `--sysroot`)

use super::*;
use std::os::unix::fs::PermissionsExt;

pub fn tree(files: &[(&str, &str)]) -> (tempfile::TempDir, Env) {
    let d = tempfile::tempdir().unwrap();
    for (p, t) in files {
        let f = d.path().join(p.trim_start_matches('/'));
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(&f, t).unwrap();
    }
    let e = Env::new(d.path().to_str().unwrap());
    (d, e)
}

pub fn names(h: &[Hit]) -> Vec<&'static str> {
    h.iter().map(|h| h.check).collect()
}

fn mode(d: &tempfile::TempDir, rel: &str, m: u32) {
    std::fs::create_dir_all(d.path().join(rel.trim_start_matches('/'))).unwrap();
    std::fs::set_permissions(d.path().join(rel.trim_start_matches('/')), std::fs::Permissions::from_mode(m)).unwrap();
}

fn sysfiles(extra: &[(&str, &str)]) -> Vec<(String, String)> {
    let base = [
        ("net/ipv4/ip_forward", "0"),
        ("net/ipv4/conf/all/rp_filter", "1"),
        ("net/ipv4/conf/default/rp_filter", "1"),
        ("net/ipv4/conf/eth0/rp_filter", "1"),
        ("net/ipv4/conf/all/accept_redirects", "0"),
        ("net/ipv4/conf/all/accept_source_route", "0"),
        ("net/ipv4/tcp_syncookies", "1"),
        ("kernel/kptr_restrict", "1"),
        ("kernel/dmesg_restrict", "1"),
        ("kernel/yama/ptrace_scope", "1"),
        ("fs/suid_dumpable", "0"),
        ("fs/protected_symlinks", "1"),
        ("fs/protected_hardlinks", "1"),
        ("kernel/randomize_va_space", "2"),
    ];
    let mut v: Vec<(String, String)> = base.iter().map(|(k, v)| (format!("/proc/sys/{k}"), format!("{v}\n"))).collect();
    for (k, val) in extra {
        let p = format!("/proc/sys/{k}");
        v.retain(|(x, _)| *x != p);
        v.push((p, format!("{val}\n")));
    }
    v
}

fn kern(extra: &[(&str, &str)], more: &[(&str, &str)]) -> Vec<&'static str> {
    let sf = sysfiles(extra);
    let mut files: Vec<(&str, &str)> = sf.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    files.extend_from_slice(more);
    let (_d, e) = tree(&files);
    names(&kernel(&e))
}

#[test]
fn kernel_clean_system_is_quiet() {
    assert!(kern(&[], &[]).is_empty());
}

#[test]
fn kernel_rp_filter() {
    let off = [("net/ipv4/conf/all/rp_filter", "0"), ("net/ipv4/conf/default/rp_filter", "0"), ("net/ipv4/conf/eth0/rp_filter", "0")];
    assert_eq!(kern(&off, &[]), vec!["hint_sysctl_rp_filter"]);
    // one real interface filters: the effective setting is on
    assert!(kern(&[("net/ipv4/conf/all/rp_filter", "0"), ("net/ipv4/conf/default/rp_filter", "0")], &[]).is_empty());
    // loose mode is fine
    assert!(kern(&[("net/ipv4/conf/all/rp_filter", "2"), ("net/ipv4/conf/default/rp_filter", "0")], &[]).is_empty());
    // a router/VPN host forwards: asymmetric routing is expected
    let mut fwd = off.to_vec();
    fwd.push(("net/ipv4/ip_forward", "1"));
    assert!(!kern(&fwd, &[("/etc/wireguard/wg0.conf", "x")]).contains(&"hint_sysctl_rp_filter"));
}

#[test]
fn kernel_redirects_and_source_route() {
    assert_eq!(kern(&[("net/ipv4/conf/all/accept_redirects", "1")], &[]), vec!["hint_sysctl_redirects"]);
    assert_eq!(kern(&[("net/ipv4/conf/all/accept_source_route", "1")], &[]), vec!["hint_sysctl_redirects"]);
    // redirects are ignored by the kernel on a forwarding host
    assert!(!kern(&[("net/ipv4/conf/all/accept_redirects", "1"), ("net/ipv4/ip_forward", "1")], &[("/etc/docker/daemon.json", "{}")]).contains(&"hint_sysctl_redirects"));
}

#[test]
fn kernel_single_parameters() {
    assert_eq!(kern(&[("net/ipv4/tcp_syncookies", "0")], &[]), vec!["hint_sysctl_syncookies"]);
    assert_eq!(kern(&[("kernel/kptr_restrict", "0")], &[]), vec!["hint_sysctl_kptr"]);
    assert!(kern(&[("kernel/kptr_restrict", "2")], &[]).is_empty());
    assert_eq!(kern(&[("kernel/dmesg_restrict", "0")], &[]), vec!["hint_sysctl_dmesg"]);
    assert_eq!(kern(&[("kernel/yama/ptrace_scope", "0")], &[]), vec!["hint_sysctl_ptrace"]);
    assert!(kern(&[("kernel/yama/ptrace_scope", "2")], &[]).is_empty());
    assert_eq!(kern(&[("fs/suid_dumpable", "1")], &[]), vec!["hint_sysctl_suid_dump"]);
    assert!(kern(&[("fs/suid_dumpable", "2")], &[]).is_empty(), "2 = readable by root only");
    assert_eq!(kern(&[("fs/protected_symlinks", "0")], &[]), vec!["hint_sysctl_links"]);
    assert_eq!(kern(&[("fs/protected_hardlinks", "0")], &[]), vec!["hint_sysctl_links"]);
    assert_eq!(kern(&[("kernel/randomize_va_space", "0")], &[]), vec!["hint_sysctl_aslr"]);
    assert_eq!(kern(&[("kernel/randomize_va_space", "1")], &[]), vec!["hint_sysctl_aslr"]);
}

#[test]
fn kernel_missing_parameters_are_not_applicable() {
    // CentOS 7 has no Yama, very old kernels no protected_*: the files are simply not there
    let (_d, e) = tree(&[("/proc/sys/kernel/kptr_restrict", "1\n"), ("/proc/sys/net/ipv4/ip_forward", "0\n")]);
    assert!(kernel(&e).is_empty());
    // garbage content
    let (_d, e) = tree(&[("/proc/sys/kernel/kptr_restrict", "zero\n"), ("/proc/sys/kernel/dmesg_restrict", "")]);
    assert!(kernel(&e).is_empty());
    // no /proc/sys at all (offline scan of a mounted image)
    let (_d, e) = tree(&[("/etc/hostname", "x\n")]);
    assert!(kernel(&e).is_empty());
}

#[test]
fn kernel_ip_forward_context() {
    let fwd = [("net/ipv4/ip_forward", "1")];
    assert_eq!(kern(&fwd, &[]), vec!["hint_sysctl_ip_forward"]);
    for ctx in [
        "/etc/docker/daemon.json",
        "/var/lib/docker/x",
        "/etc/wireguard/wg0.conf",
        "/etc/openvpn/server.conf",
        "/var/lib/kubelet/config",
        "/etc/libvirt/qemu.conf",
        "/etc/containers/policy.json",
        "/var/lib/tailscale/x",
    ] {
        assert!(kern(&fwd, &[(ctx, "x")]).is_empty(), "{ctx}");
    }
    // forced on purpose in the sysctl configuration
    assert!(kern(&fwd, &[("/etc/sysctl.d/99-forward.conf", "# routing\nnet.ipv4.ip_forward = 1\n")]).is_empty());
    assert!(kern(&fwd, &[("/etc/sysctl.conf", "net/ipv4/ip_forward=1\n")]).is_empty());
    assert!(kern(&fwd, &[("/etc/ufw/sysctl.conf", "net/ipv4/ip_forward=1\n")]).is_empty());
    // a commented line is not a decision
    assert_eq!(kern(&fwd, &[("/etc/sysctl.conf", "#net.ipv4.ip_forward=1\n")]), vec!["hint_sysctl_ip_forward"]);
    // docker0 bridge without any docker folder
    let sf = sysfiles(&fwd);
    let mut files: Vec<(&str, &str)> = sf.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    files.push(("/sys/class/net/docker0/address", "x"));
    let (_d, e) = tree(&files);
    assert!(kernel(&e).is_empty());
}

#[test]
fn kernel_not_judged_in_container() {
    let sf = sysfiles(&[("kernel/kptr_restrict", "0"), ("kernel/randomize_va_space", "0")]);
    let mut files: Vec<(&str, &str)> = sf.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    files.push(("/.dockerenv", ""));
    let (_d, e) = tree(&files);
    assert!(kernel(&e).is_empty());
}

// ---- mounts
const MI_ROOT: &str = "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n";

fn mi(extra: &str) -> String {
    format!("{MI_ROOT}{extra}")
}

#[test]
fn mount_lookup_longest_wins() {
    let t = mi("30 22 0:25 / /tmp rw,nosuid,nodev,noexec shared:2 - tmpfs tmpfs rw\n");
    let (mp, ty, o) = mount_of(&t, "/tmp").unwrap();
    assert_eq!((mp.as_str(), ty.as_str()), ("/tmp", "tmpfs"));
    assert!(o.contains(&"noexec".to_string()));
    assert_eq!(mount_of(&t, "/var/tmp").unwrap().0, "/");
    assert_eq!(mount_of(&t, "/tmp/x/y").unwrap().0, "/tmp");
    assert_eq!(mount_of(&t, "/tmpfoo").unwrap().0, "/");
}

#[test]
fn tmp_mount_positive_negative() {
    let (_d, e) = tree(&[("/tmp/.k", ""), ("/var/tmp/.k", ""), ("/proc/self/mountinfo", &mi(""))]);
    let h = tmp_mount(&e);
    assert_eq!(names(&h), vec!["hint_tmp_mount"]);
    assert!(h[0].title.contains("/tmp") && h[0].title.contains("/var/tmp"), "{}", h[0].title);
    assert_eq!(h[0].sev, Severity::Info);
    assert!(h[0].detail.contains("Possible side effect"));
    // everything noexec
    let all = mi("30 22 0:25 / /tmp rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n31 22 0:26 / /var/tmp rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n");
    let (_d, e) = tree(&[("/tmp/.k", ""), ("/var/tmp/.k", ""), ("/proc/self/mountinfo", &all)]);
    assert!(tmp_mount(&e).is_empty());
    // only /dev/shm open
    let shm = mi("30 22 0:25 / /tmp rw,noexec - tmpfs tmpfs rw\n31 22 0:26 / /dev/shm rw,nosuid,nodev - tmpfs tmpfs rw\n");
    let (_d, e) = tree(&[("/tmp/.k", ""), ("/dev/shm/.k", ""), ("/proc/self/mountinfo", &shm)]);
    let h = tmp_mount(&e);
    assert_eq!(names(&h), vec!["hint_tmp_mount"]);
    assert!(h[0].title.ends_with("/dev/shm"));
    // network file system: never judged
    let nfs = mi("30 22 0:25 / /tmp rw - nfs4 server:/x rw\n");
    let (_d, e) = tree(&[("/tmp/.k", ""), ("/proc/self/mountinfo", &nfs)]);
    assert!(tmp_mount(&e).is_empty());
    // no mountinfo / no /tmp (minimal image): not applicable
    let (_d, e) = tree(&[("/etc/hostname", "x")]);
    assert!(tmp_mount(&e).is_empty());
    // container
    let (_d, e) = tree(&[("/tmp/.k", ""), ("/.dockerenv", ""), ("/proc/self/mountinfo", &mi(""))]);
    assert!(tmp_mount(&e).is_empty());
}

#[test]
fn sticky_bit() {
    let d = tempfile::tempdir().unwrap();
    let e = Env::new(d.path().to_str().unwrap());
    mode(&d, "/tmp", 0o1777);
    mode(&d, "/var/tmp", 0o1777);
    assert!(tmp_sticky(&e).is_empty());
    mode(&d, "/var/tmp", 0o777);
    let h = tmp_sticky(&e);
    assert_eq!(names(&h), vec!["hint_tmp_sticky"]);
    assert!(h[0].title.contains("/var/tmp (0777)"), "{}", h[0].title);
    // not world writable: fine; a symlink is not followed
    mode(&d, "/var/tmp", 0o755);
    assert!(tmp_sticky(&e).is_empty());
    std::os::unix::fs::symlink("/tmp", d.path().join("var/lock")).unwrap();
    assert!(tmp_sticky(&e).is_empty());
    mode(&d, "/var/lib/php/sessions", 0o777);
    assert_eq!(names(&tmp_sticky(&e)), vec!["hint_tmp_sticky"]);
    mode(&d, "/var/lib/php/sessions", 0o1733);
    assert!(tmp_sticky(&e).is_empty());
}

// ---- logging
#[test]
fn journal_volatile_cases() {
    let (_d, e) = tree(&[("/run/systemd/system/.k", "")]);
    assert_eq!(names(&journal_volatile(&e)), vec!["hint_journal_volatile"]);
    // persistent directory exists (Debian default)
    let (_d, e) = tree(&[("/run/systemd/system/.k", ""), ("/var/log/journal/.k", "")]);
    assert!(journal_volatile(&e).is_empty());
    // rsyslog writes the classic files
    let (_d, e) = tree(&[("/run/systemd/system/.k", ""), ("/var/log/auth.log", "Dec 1 sshd: Accepted\n")]);
    assert!(journal_volatile(&e).is_empty());
    // an empty classic file does not count
    let (_d, e) = tree(&[("/run/systemd/system/.k", ""), ("/var/log/syslog", "")]);
    assert_eq!(names(&journal_volatile(&e)), vec!["hint_journal_volatile"]);
    // Storage=persistent without the folder yet
    let (_d, e) = tree(&[("/run/systemd/system/.k", ""), ("/etc/systemd/journald.conf", "[Journal]\n#Storage=auto\nStorage=persistent\n")]);
    assert!(journal_volatile(&e).is_empty());
    // Storage=volatile on purpose with the folder present
    let (_d, e) = tree(&[("/run/systemd/system/.k", ""), ("/var/log/journal/.k", ""), ("/etc/systemd/journald.conf.d/50.conf", "[Journal]\nStorage=volatile\n")]);
    assert_eq!(names(&journal_volatile(&e)), vec!["hint_journal_volatile"]);
    // no systemd (Alpine, old SysV, container): not applicable
    let (_d, e) = tree(&[("/etc/hostname", "x")]);
    assert!(journal_volatile(&e).is_empty());
    let (_d, e) = tree(&[("/run/systemd/system/.k", ""), ("/.dockerenv", "")]);
    assert!(journal_volatile(&e).is_empty());
}

#[test]
fn audit_rules() {
    let opts = "-D\n-b 8192\n-f 1\n--backlog_wait_time 60000\n# comment\n";
    let (_d, e) = tree(&[("/sbin/auditd", "x"), ("/etc/audit/rules.d/audit.rules", opts)]);
    assert_eq!(names(&audit_no_rules(&e)), vec!["hint_audit_norules"]);
    let (_d, e) = tree(&[("/usr/sbin/auditd", "x"), ("/etc/audit/rules.d/audit.rules", &format!("{opts}-w /etc/passwd -p wa -k identity\n"))]);
    assert!(audit_no_rules(&e).is_empty());
    let (_d, e) = tree(&[("/usr/sbin/auditd", "x"), ("/etc/audit/rules.d/a.rules", opts), ("/etc/audit/audit.rules", "-a always,exit -F arch=b64 -S execve\n")]);
    assert!(audit_no_rules(&e).is_empty(), "compiled rules count");
    // not installed / no folder: not applicable
    let (_d, e) = tree(&[("/etc/audit/rules.d/audit.rules", opts)]);
    assert!(audit_no_rules(&e).is_empty());
    let (_d, e) = tree(&[("/usr/sbin/auditd", "x")]);
    assert!(audit_no_rules(&e).is_empty());
}

#[test]
fn logrotate_cases() {
    let d = tempfile::tempdir().unwrap();
    let e = Env::new(d.path().to_str().unwrap());
    let log = d.path().join("var/log/nginx/access.log");
    std::fs::create_dir_all(log.parent().unwrap()).unwrap();
    std::fs::write(&log, "x").unwrap();
    assert!(logrotate_missing(&e).is_empty(), "small log");
    std::fs::File::options().write(true).open(&log).unwrap().set_len(150 << 20).unwrap();
    let h = logrotate_missing(&e);
    assert_eq!(names(&h), vec!["hint_logrotate_missing"]);
    assert_eq!(h[0].path, "/var/log/nginx/access.log");
    std::fs::create_dir_all(d.path().join("usr/sbin")).unwrap();
    std::fs::write(d.path().join("usr/sbin/logrotate"), "").unwrap();
    assert!(logrotate_missing(&e).is_empty(), "logrotate installed");
    std::fs::remove_file(d.path().join("usr/sbin/logrotate")).unwrap();
    std::fs::create_dir_all(d.path().join("etc")).unwrap();
    std::fs::write(d.path().join("etc/logrotate.conf"), "weekly\n").unwrap();
    assert!(logrotate_missing(&e).is_empty(), "configuration present");
}

// ---- services
#[test]
fn legacy_services() {
    let (_d, e) = tree(&[("/etc/inetd.conf", "#telnet stream tcp nowait root /usr/sbin/tcpd in.telnetd\nftp stream tcp nowait root x y\n")]);
    assert!(legacy_inetd(&e).is_empty());
    let (_d, e) = tree(&[("/etc/inetd.conf", "telnet stream tcp nowait root /usr/sbin/tcpd in.telnetd\n")]);
    let h = legacy_inetd(&e);
    assert_eq!(names(&h), vec!["hint_legacy_inetd"]);
    assert!(h[0].title.contains("telnet (inetd)"));
    let (_d, e) = tree(&[("/etc/xinetd.d/telnet", "service telnet\n{\n\tdisable = no\n\tsocket_type = stream\n}\n")]);
    assert_eq!(names(&legacy_inetd(&e)), vec!["hint_legacy_inetd"]);
    let (_d, e) = tree(&[("/etc/xinetd.d/telnet", "service telnet\n{\n\tdisable = yes\n}\n"), ("/etc/xinetd.d/tftp.rpmsave", "service tftp\n{\n}\n")]);
    assert!(legacy_inetd(&e).is_empty());
    let (_d, e) = tree(&[("/etc/xinetd.d/two", "service echo\n{\n disable = yes\n}\nservice daytime\n{\n disable = no\n}\n")]);
    let h = legacy_inetd(&e);
    assert!(h[0].title.contains("daytime") && !h[0].title.contains("echo"), "{}", h[0].title);
    // enabled systemd unit
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join("etc/systemd/system/sockets.target.wants")).unwrap();
    std::os::unix::fs::symlink("/lib/systemd/system/telnet.socket", d.path().join("etc/systemd/system/sockets.target.wants/telnet.socket")).unwrap();
    let e = Env::new(d.path().to_str().unwrap());
    assert_eq!(names(&legacy_inetd(&e)), vec!["hint_legacy_inetd"]);
    // nothing there
    let (_d, e) = tree(&[("/etc/hostname", "x")]);
    assert!(legacy_inetd(&e).is_empty());
}

fn wants(d: &tempfile::TempDir, unit: &str) {
    let dir = d.path().join("etc/systemd/system/multi-user.target.wants");
    std::fs::create_dir_all(&dir).unwrap();
    std::os::unix::fs::symlink(format!("/lib/systemd/system/{unit}"), dir.join(unit)).unwrap();
}

#[test]
fn unneeded_services() {
    let d = tempfile::tempdir().unwrap();
    let e = Env::new(d.path().to_str().unwrap());
    assert!(unneeded_service(&e).is_empty());
    wants(&d, "avahi-daemon.service");
    wants(&d, "cups.service");
    let h = unneeded_service(&e);
    assert_eq!(names(&h), vec!["hint_unneeded_service"]);
    assert!(h[0].title.contains("avahi-daemon, cups"), "{}", h[0].title);
    // OpenRC (Alpine)
    let d2 = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d2.path().join("etc/runlevels/default")).unwrap();
    std::fs::write(d2.path().join("etc/runlevels/default/avahi-daemon"), "").unwrap();
    assert_eq!(names(&unneeded_service(&Env::new(d2.path().to_str().unwrap()))), vec!["hint_unneeded_service"]);
    // rpcbind with an NFS export is needed
    let d3 = tempfile::tempdir().unwrap();
    wants(&d3, "rpcbind.service");
    let e3 = Env::new(d3.path().to_str().unwrap());
    assert_eq!(names(&unneeded_service(&e3)), vec!["hint_unneeded_service"]);
    std::fs::create_dir_all(d3.path().join("etc")).unwrap();
    std::fs::write(d3.path().join("etc/exports"), "/srv 10.0.0.0/24(rw)\n").unwrap();
    assert!(unneeded_service(&e3).is_empty());
    // a desktop (graphical default target) uses them
    let d4 = tempfile::tempdir().unwrap();
    wants(&d4, "avahi-daemon.service");
    std::os::unix::fs::symlink("/lib/systemd/system/graphical.target", d4.path().join("etc/systemd/system/default.target")).unwrap();
    assert!(unneeded_service(&Env::new(d4.path().to_str().unwrap())).is_empty());
}

// ---- accounts
const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:d:/usr/sbin:/usr/sbin/nologin\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\nweb:x:1002:1002::/home/web:/bin/bash\nsvc:x:998:998::/var/lib/svc:/bin/bash\nguest:x:1003:1003::/home/guest:/usr/sbin/nologin\n";

#[test]
fn rhosts_cases() {
    let (_d, e) = tree(&[("/etc/passwd", PASSWD), ("/home/alice/.rhosts", "")]);
    assert!(rhosts(&e).is_empty(), "an empty file is no trust");
    let (_d, e) = tree(&[("/etc/passwd", PASSWD), ("/home/alice/.rhosts", "host1 bob\n")]);
    let h = rhosts(&e);
    assert_eq!(names(&h), vec!["hint_rhosts"]);
    assert_eq!(h[0].path, "/home/alice/.rhosts");
    let (_d, e) = tree(&[("/etc/hosts.equiv", "# nothing\n"), ("/etc/passwd", PASSWD)]);
    assert!(rhosts(&e).is_empty());
    let (_d, e) = tree(&[("/etc/hosts.equiv", "+ +\n")]);
    assert_eq!(names(&rhosts(&e)), vec!["hint_rhosts"]);
    // nologin accounts are not login accounts
    let (_d, e) = tree(&[("/etc/passwd", PASSWD), ("/home/guest/.shosts", "x y\n")]);
    assert!(rhosts(&e).is_empty());
    let (_d, e) = tree(&[("/etc/hostname", "x")]);
    assert!(rhosts(&e).is_empty());
}

#[test]
fn home_permissions() {
    let (d, e) = tree(&[("/etc/passwd", PASSWD)]);
    mode(&d, "/home/alice", 0o755);
    mode(&d, "/home/bob", 0o750);
    mode(&d, "/home/web", 0o755);
    mode(&d, "/home/web/public_html", 0o755);
    mode(&d, "/var/lib/svc", 0o755);
    mode(&d, "/home/guest", 0o777);
    mode(&d, "/root", 0o700);
    let h = home_perms(&e);
    assert_eq!(names(&h), vec!["hint_home_perms"]);
    assert!(h[0].title.contains("/home/alice (0755, alice)"), "{}", h[0].title);
    for not in ["bob", "/home/web", "svc", "guest"] {
        assert!(!h[0].title.contains(not), "{}", h[0].title);
    }
    // execute only (hosting set-ups) is fine
    mode(&d, "/home/alice", 0o711);
    assert!(home_perms(&e).is_empty());
    mode(&d, "/home/alice", 0o702);
    assert_eq!(names(&home_perms(&e)), vec!["hint_home_perms"]);
    // /root readable by others
    mode(&d, "/home/alice", 0o700);
    mode(&d, "/root", 0o755);
    assert!(home_perms(&e)[0].title.contains("/root"));
}

// ---- package sources
fn pk(files: &[(&str, &str)]) -> Vec<Hit> {
    let (_d, e) = tree(files);
    pkg_unsigned(&e)
}

#[test]
fn package_signature_checks() {
    assert!(pk(&[("/etc/apt/sources.list", "deb http://deb.debian.org/debian bookworm main\n")]).is_empty());
    assert_eq!(names(&pk(&[("/etc/apt/apt.conf.d/99x", "APT::Get::AllowUnauthenticated \"true\";\n")])), vec!["hint_pkg_unsigned"]);
    assert!(pk(&[("/etc/apt/apt.conf.d/99x", "APT::Get::AllowUnauthenticated \"false\";\n")]).is_empty());
    assert!(pk(&[("/etc/apt/apt.conf.d/99x", "// APT::Get::AllowUnauthenticated \"true\";\n/* Acquire::AllowInsecureRepositories \"true\"; */\n")]).is_empty(), "apt comments");
    assert_eq!(names(&pk(&[("/etc/apt/sources.list.d/x.list", "deb [trusted=yes] http://repo.example.com/ stable main\n")])), vec!["hint_pkg_unsigned"]);
    assert!(pk(&[("/etc/apt/sources.list.d/x.list", "deb [trusted=yes] file:/srv/repo ./\n")]).is_empty(), "local repository");
    assert_eq!(names(&pk(&[("/etc/yum.repos.d/a.repo", "[a]\nname=a\nbaseurl=http://x/\nenabled=1\ngpgcheck=0\n")])), vec!["hint_pkg_unsigned"]);
    assert!(pk(&[("/etc/yum.repos.d/a.repo", "[a]\nbaseurl=http://x/\nenabled=0\ngpgcheck=0\n")]).is_empty(), "disabled repository");
    assert!(pk(&[("/etc/yum.repos.d/a.repo", "[a]\nbaseurl=file:///mnt/cd\ngpgcheck=0\n")]).is_empty(), "local media");
    assert!(pk(&[("/etc/yum.repos.d/a.repo", "[a]\nbaseurl=http://x/\ngpgcheck=1\n[b]\nbaseurl=http://y/\ngpgcheck=1\n")]).is_empty());
    // the second section is the bad one
    assert_eq!(names(&pk(&[("/etc/yum.repos.d/a.repo", "[a]\nbaseurl=http://x/\ngpgcheck=1\n[b]\nbaseurl=http://y/\ngpgcheck=0\n")])), vec!["hint_pkg_unsigned"]);
    assert_eq!(names(&pk(&[("/etc/dnf/dnf.conf", "[main]\ngpgcheck=0\n")])), vec!["hint_pkg_unsigned"]);
    assert!(pk(&[("/etc/dnf/dnf.conf", "[main]\ngpgcheck=1\ninstallonly_limit=3\n")]).is_empty());
    assert_eq!(names(&pk(&[("/etc/zypp/zypp.conf", "[main]\ngpgcheck = off\n")])), vec!["hint_pkg_unsigned"]);
    assert_eq!(names(&pk(&[("/etc/zypp/repos.d/a.repo", "[a]\nenabled=1\ngpgcheck=0\nbaseurl=http://x\n")])), vec!["hint_pkg_unsigned"]);
    assert_eq!(names(&pk(&[("/etc/pacman.conf", "[options]\nSigLevel = Never\n")])), vec!["hint_pkg_unsigned"]);
    assert!(pk(&[("/etc/pacman.conf", "[options]\nSigLevel = Required DatabaseOptional\nLocalFileSigLevel = Optional\n")]).is_empty());
    assert!(pk(&[("/etc/apk/repositories", "http://dl-cdn.alpinelinux.org/alpine/v3.20/main\n")]).is_empty());
}

// ---- robustness: FIFO, huge file, /dev/zero, symlink loops
#[test]
fn hostile_files_do_not_hang_or_fill_memory() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    for dir in ["etc/ssh", "etc/audit/rules.d", "etc/apt", "etc/yum.repos.d", "etc/mysql", "etc/snmp", "etc/nginx", "proc/sys/kernel", "etc/systemd"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    // FIFO as configuration file
    for f in ["etc/ssh/sshd_config", "etc/passwd"] {
        let c = std::ffi::CString::new(root.join(f).to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    }
    // 1 GB sparse file
    let big = std::fs::File::create(root.join("etc/snmp/snmpd.conf")).unwrap();
    big.set_len(1 << 30).unwrap();
    // /dev/zero behind symlinks
    std::os::unix::fs::symlink("/dev/zero", root.join("etc/mysql/my.cnf")).unwrap();
    std::os::unix::fs::symlink("/dev/zero", root.join("etc/apt/sources.list")).unwrap();
    std::os::unix::fs::symlink("/dev/zero", root.join("proc/sys/kernel/kptr_restrict")).unwrap();
    // symlink loops
    std::os::unix::fs::symlink(root.join("etc/nginx/b"), root.join("etc/nginx/a")).unwrap();
    std::os::unix::fs::symlink(root.join("etc/nginx/a"), root.join("etc/nginx/b")).unwrap();
    std::os::unix::fs::symlink(root.join("etc/nginx"), root.join("etc/nginx/self")).unwrap();
    std::os::unix::fs::symlink(root.join("etc/yum.repos.d/x.repo"), root.join("etc/yum.repos.d/x.repo")).unwrap();
    let e = Env::new(root.to_str().unwrap());
    let t0 = std::time::Instant::now();
    let h = collect(&e);
    assert!(t0.elapsed().as_secs() < 10, "took {:?}", t0.elapsed());
    assert!(h.is_empty(), "{:?}", names(&h));
}

#[test]
fn every_hint_is_info_hardening_with_warning() {
    let sf = sysfiles(&[
        ("net/ipv4/conf/all/rp_filter", "0"),
        ("net/ipv4/conf/default/rp_filter", "0"),
        ("net/ipv4/conf/eth0/rp_filter", "0"),
        ("net/ipv4/conf/all/accept_redirects", "1"),
        ("net/ipv4/tcp_syncookies", "0"),
        ("kernel/kptr_restrict", "0"),
        ("kernel/dmesg_restrict", "0"),
        ("kernel/yama/ptrace_scope", "0"),
        ("fs/suid_dumpable", "1"),
        ("fs/protected_symlinks", "0"),
        ("kernel/randomize_va_space", "0"),
    ]);
    let mut files: Vec<(&str, &str)> = sf.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    files.push(("/proc/self/mountinfo", MI_ROOT));
    files.push(("/tmp/.k", ""));
    files.push(("/run/systemd/system/.k", ""));
    let (_d, e) = tree(&files);
    let h = collect(&e);
    assert!(h.len() >= 10, "{:?}", names(&h));
    for x in &h {
        assert_eq!((x.sev, x.cat), (Severity::Info, Category::Hardening), "{}", x.check);
        assert!(x.check.starts_with("hint_"), "{}", x.check);
        assert!(x.detail.contains("Fix: ") && x.detail.contains("Possible side effect: ") && x.detail.contains("intended"), "{}", x.check);
        assert!(!x.title.is_empty() && !x.title.contains('\n'));
    }
}
