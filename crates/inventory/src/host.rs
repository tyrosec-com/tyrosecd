//! Hardening-relevant system information for the security score (plan B2):
//! effective SSH server settings and "reboot required".
//! Only reads files – no `sshd -T`, no process start.

use std::path::Path;

use serde::Serialize;

#[derive(Serialize, Debug, Default, Clone, PartialEq)]
pub struct Ssh {
    /// sshd installed (configuration found)
    pub present: bool,
    /// yes | no | prohibit-password | forced-commands-only (default: prohibit-password)
    pub permit_root_login: String,
    pub password_authentication: bool,
    pub kbd_interactive_authentication: bool,
    pub permit_empty_passwords: bool,
    pub ports: Vec<u16>,
    /// `UsePAM` as configured (global value); None: not set in the configuration (distribution default, not known here).
    /// The control center uses it to check CVE preconditions (e.g. OpenSSH issues that need PAM off).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub use_pam: Option<bool>,
    /// `AuthenticationMethods` as configured (first value, lower-case, at most 256 characters); None: not set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authentication_methods: Option<String>,
    /// A login with a plain password (without a key or a second factor) is possible, see [`password_possible`].
    /// Older agents do not send this field: the control center then falls back to the two flags above.
    pub password_possible: bool,
}

/// Can someone log in with a password alone? Conservative: only clear evidence lowers the answer.
/// - password login is configured when `PasswordAuthentication` is on, or `KbdInteractiveAuthentication` is on together
///   with PAM (`UsePAM` unset counts as on - Debian/Ubuntu ship `UsePAM yes`; only an explicit `no` removes it) and PAM
///   asks for no one-time code or second factor (`otp`);
/// - `AuthenticationMethods` takes it back when EVERY alternative (separated by blanks, steps separated by commas)
///   demands `publickey`, e.g. `publickey,password` or `publickey,keyboard-interactive:pam`; `publickey password`
///   (two alternatives) stays possible.
pub fn password_possible(password: bool, kbd: bool, use_pam: Option<bool>, methods: Option<&str>, otp: bool) -> bool {
    let configured = password || (kbd && use_pam != Some(false) && !otp);
    if !configured {
        return false;
    }
    let Some(m) = methods else { return true };
    let alts: Vec<&str> = m.split_whitespace().collect();
    if alts.is_empty() {
        return true;
    }
    let all_key = alts.iter().all(|alt| alt.split(',').any(|step| step.split(':').next() == Some("publickey")));
    !all_key
}

/// Read the sshd configuration: first value wins (like sshd), `Include` is expanded in place,
/// `Match` blocks are ignored for the global values.
pub fn ssh(root: &str) -> Ssh {
    let main = format!("{}/etc/ssh/sshd_config", root.trim_end_matches('/'));
    if !Path::new(&main).exists() {
        return Ssh::default();
    }
    let mut vals: Vec<(String, String)> = Vec::new();
    let mut match_password = false;
    read_conf(root, &main, &mut vals, 0, &mut match_password);
    let get = |k: &str| vals.iter().find(|(key, _)| key == k).map(|(_, v)| v.to_lowercase());
    let yes = |k: &str, default: bool| get(k).map(|v| v == "yes").unwrap_or(default);
    let mut ports: Vec<u16> = vals.iter().filter(|(k, _)| k == "port").filter_map(|(_, v)| v.parse().ok()).collect();
    if ports.is_empty() {
        ports.push(22);
    }
    ports.dedup();
    // ChallengeResponseAuthentication is the old name of KbdInteractiveAuthentication
    let kbd = get("kbdinteractiveauthentication").or_else(|| get("challengeresponseauthentication"));
    let methods_full = get("authenticationmethods");
    let password_authentication = yes("passwordauthentication", true);
    let kbd_interactive_authentication = kbd.map(|v| v == "yes").unwrap_or(true);
    let use_pam = get("usepam").and_then(|v| match v.as_str() {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    });
    // second factor in sshd's PAM stack (only read when it could matter)
    let otp = kbd_interactive_authentication && !password_authentication && tyrosd_source_auth::pam_otp_in(root);
    Ssh {
        present: true,
        permit_root_login: get("permitrootlogin").unwrap_or_else(|| "prohibit-password".into()),
        password_authentication,
        kbd_interactive_authentication,
        permit_empty_passwords: yes("permitemptypasswords", false),
        ports,
        use_pam,
        // a Match block with PasswordAuthentication yes: for those users a password works (conservative: possible)
        password_possible: match_password || password_possible(password_authentication, kbd_interactive_authentication, use_pam, methods_full.as_deref(), otp),
        authentication_methods: methods_full.map(|v| v.chars().take(256).collect()),
    }
}

/// `match_password`: a `Match` block (rest of this file) allows `PasswordAuthentication yes` - for some users a password works
fn read_conf(root: &str, path: &str, out: &mut Vec<(String, String)>, depth: u8, match_password: &mut bool) {
    if depth > 4 {
        return;
    }
    let Some(s) = tyrosd_core::fsutil::safe_read_string(path, tyrosd_core::fsutil::CONFIG_MAX) else { return };
    let mut in_match = false;
    for line in s.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let mut it = l.splitn(2, |c: char| c.is_whitespace() || c == '=');
        let key = it.next().unwrap_or("").to_lowercase();
        let val = it.next().unwrap_or("").trim().trim_start_matches('=').trim().trim_matches('"').to_string();
        if key == "match" {
            in_match = true; // from here on only conditional values: not global, but remembered for password_possible
            continue;
        }
        if in_match {
            if key == "passwordauthentication" && val.eq_ignore_ascii_case("yes") {
                *match_password = true;
            }
            continue;
        }
        if key == "include" {
            for pat in val.split_whitespace() {
                let full = if pat.starts_with('/') { format!("{}{}", root.trim_end_matches('/'), pat) } else { format!("{}/etc/ssh/{}", root.trim_end_matches('/'), pat) };
                let mut files = expand(&full);
                files.sort();
                for f in files {
                    read_conf(root, &f, out, depth + 1, match_password);
                }
            }
            continue;
        }
        if key == "port" || !out.iter().any(|(k, _)| *k == key) {
            out.push((key, val));
        }
    }
}

/// simple glob expansion for `Include /etc/ssh/sshd_config.d/*.conf`
fn expand(pat: &str) -> Vec<String> {
    let Some(star) = pat.rfind('*') else { return vec![pat.to_string()] };
    let dir_end = pat[..star].rfind('/').unwrap_or(0);
    let (dir, file_pat) = (&pat[..dir_end], &pat[dir_end + 1..]);
    let (pre, suf) = file_pat.split_once('*').unwrap_or((file_pat, ""));
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    rd.flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(pre) && n.ends_with(suf))
        .map(|n| format!("{dir}/{n}"))
        .collect()
}

#[derive(Serialize, Debug, Default)]
pub struct Reboot {
    pub running_kernel: String,
    pub newest_kernel: String,
    /// /var/run/reboot-required (Debian/Ubuntu) present
    pub flag_file: bool,
    pub required: bool,
}

pub fn reboot() -> Reboot {
    let running = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string();
    let newest = std::fs::read_dir("/boot")
        .map(|rd| {
            let mut ks: Vec<String> = rd
                .flatten()
                .filter_map(|e| e.file_name().to_string_lossy().strip_prefix("vmlinuz-").map(str::to_string))
                .filter(|v| !v.contains("rescue"))
                .collect();
            ks.sort_by(|a, b| version_key(a).cmp(&version_key(b)));
            ks.pop().unwrap_or_default()
        })
        .unwrap_or_default();
    let flag = Path::new("/var/run/reboot-required").exists() || Path::new("/run/reboot-required").exists();
    let required = flag || (!newest.is_empty() && !running.is_empty() && newest != running);
    Reboot { running_kernel: running, newest_kernel: newest, flag_file: flag, required }
}

/// USB mass storage drivers (usb-storage, uas): available, loaded, blocked? (0.9.7, usb2shell CVE-2026-98232 – the
/// central server suggests blocking them until the kernel is updated, only where a matching kernel flaw is open)
#[derive(Serialize, Debug, Default, PartialEq)]
pub struct UsbStorage {
    /// "module" (loadable), "builtin" (compiled into the kernel, cannot be blocked via modprobe), "none"
    pub driver: String,
    pub loaded: bool,
    /// `install usb-storage /bin/false` (or /bin/true) in modprobe.d – loading is prevented
    pub blocked: bool,
    /// only `blacklist usb-storage` – does not stop loading on demand
    pub blacklisted: bool,
}

pub fn usb_storage(root: &str) -> UsbStorage {
    let rel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string();
    // live system: the module directory is inaccessible inside the service (ProtectKernelModules) – read through
    // PID 1's root (0.9.15; before, `driver` was "none" on every server); test roots: under the prefix
    let rd = |name: &str| {
        if root.is_empty() || root == "/" {
            tyrosd_core::kmod::read_for(&rel, name).unwrap_or_default()
        } else {
            std::fs::read_to_string(format!("{root}/lib/modules/{rel}/{name}")).unwrap_or_default()
        }
    };
    let builtin = rd("modules.builtin").lines().any(|l| l.ends_with("/usb-storage.ko") || l.ends_with("/uas.ko"));
    let module = rd("modules.dep").lines().any(|l| l.contains("/usb-storage.ko") || l.contains("/uas.ko"));
    let loaded = Path::new(&format!("{root}/sys/module/usb_storage")).exists() || Path::new(&format!("{root}/sys/module/uas")).exists();
    // module directory not readable at all: a loaded loadable driver (`initstate` exists only for modules, not for
    // built-in drivers) still shows that USB storage works
    let module = module
        || (!builtin && ["usb_storage", "uas"].iter().any(|m| Path::new(&format!("{root}/sys/module/{m}/initstate")).exists()));
    let (mut blocked, mut blacklisted) = (false, false);
    for dir in ["/etc/modprobe.d", "/usr/lib/modprobe.d", "/lib/modprobe.d", "/run/modprobe.d"] {
        let Ok(rdir) = std::fs::read_dir(format!("{root}{dir}")) else { continue };
        for e in rdir.flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".conf")) {
            let (b, bl) = modprobe_blocks(&tyrosd_core::fsutil::config_text(e.path()));
            blocked |= b;
            blacklisted |= bl;
        }
    }
    let driver = if builtin { "builtin" } else if module { "module" } else { "none" };
    UsbStorage { driver: driver.into(), loaded, blocked, blacklisted }
}

/// Time synchronization of the server (since 0.9.17): which daemon keeps the clock and whether it runs. Only used to choose the
/// instructions in the control center; the deviation of the clock itself is measured through the heartbeat (`clock_ms`), so no
/// clock system call is needed (the service runs with `ProtectClock=yes`). Reads the process list (`comm`) and `lstat`s the
/// enabled-unit links; never starts `chronyc`, `timedatectl` or `ntpq`.
#[derive(Serialize, Debug, Default, Clone, PartialEq)]
pub struct TimeSync {
    /// chrony | timesyncd | ntpd | none
    pub daemon: String,
    pub running: bool,
}

/// Daemon of a process name (`comm`, 15 characters at most)
fn time_daemon_of_comm(comm: &str) -> Option<&'static str> {
    match comm {
        "chronyd" => Some("chrony"),
        "systemd-timesyn" | "systemd-timesyncd" => Some("timesyncd"),
        "ntpd" | "openntpd" => Some("ntpd"),
        _ => None,
    }
}

/// Daemon of an enabled unit (`<name>.service` link below `/etc/systemd/system/*.wants/`)
fn time_daemon_of_unit(unit: &str) -> Option<&'static str> {
    match unit {
        "chrony.service" | "chronyd.service" => Some("chrony"),
        "systemd-timesyncd.service" => Some("timesyncd"),
        "ntp.service" | "ntpd.service" | "openntpd.service" => Some("ntpd"),
        _ => None,
    }
}

pub fn time_sync(root: &str) -> TimeSync {
    let rank = |d: &str| ["chrony", "timesyncd", "ntpd"].iter().position(|x| *x == d).unwrap_or(9);
    // running: process names (at most 20 000 entries)
    let mut running: Option<&'static str> = None;
    if let Ok(rd) = std::fs::read_dir(format!("{root}/proc")) {
        for e in rd.flatten().take(20_000) {
            if !e.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let comm = std::fs::read_to_string(e.path().join("comm")).unwrap_or_default();
            if let Some(d) = time_daemon_of_comm(comm.trim()) {
                if running.map_or(true, |r| rank(d) < rank(r)) {
                    running = Some(d);
                }
            }
        }
    }
    if let Some(d) = running {
        return TimeSync { daemon: d.into(), running: true };
    }
    // enabled but not running (or a container/chroot without the process): the unit links
    let mut enabled: Option<&'static str> = None;
    for dir in ["multi-user.target.wants", "sysinit.target.wants", "network-online.target.wants", "default.target.wants"] {
        let Ok(rd) = std::fs::read_dir(format!("{root}/etc/systemd/system/{dir}")) else { continue };
        for e in rd.flatten().take(500) {
            if let Some(d) = time_daemon_of_unit(&e.file_name().to_string_lossy()) {
                if enabled.map_or(true, |r| rank(d) < rank(r)) {
                    enabled = Some(d);
                }
            }
        }
    }
    match enabled {
        Some(d) => TimeSync { daemon: d.into(), running: false },
        None => TimeSync { daemon: "none".into(), running: false },
    }
}

/// fail2ban state (plan B7/C3): is a rule for SSH really active? Only counts and truth values – no jail names with
/// addresses, no `ignoreip` entries (they often hold admin addresses). Reads the files only, never starts `fail2ban-client`.
#[derive(Serialize, Debug, Default, Clone, PartialEq)]
pub struct Fail2ban {
    /// configuration or program of fail2ban found on the disk
    pub present: bool,
    /// configuration read completely – without it there is no statement (`ssh_jail` is then not reliable)
    pub parsed: bool,
    pub enabled_jails: u32,
    /// an enabled jail watches sshd (name/filter contains "ssh", or the port is `ssh`/`22`/the configured SSH port)
    pub ssh_jail: bool,
    /// `ignoreip` excludes everything or a large public network from banning
    pub ignoreip_wide: bool,
}

const F2B_FILE_MAX: u64 = 256 * 1024;
const F2B_FILES_MAX: usize = 40;

/// Value of an `ignoreip` entry that makes banning pointless (0.0.0.0/0, ::/0, public IPv4 network with prefix <= 12)
fn ignoreip_wide_token(t: &str) -> bool {
    let t = t.trim().trim_matches(|c| c == ',' || c == '[' || c == ']');
    let Some((addr, len)) = t.split_once('/') else { return false };
    let Ok(len) = len.parse::<u32>() else { return false };
    if len == 0 {
        return addr == "0.0.0.0" || addr == "::" || addr.is_empty();
    }
    if len > 12 {
        return false;
    }
    if let Ok(a) = addr.parse::<std::net::Ipv4Addr>() {
        return !(a.is_private() || a.is_loopback() || a.is_link_local() || a.octets()[0] == 100 && (64..128).contains(&a.octets()[1]));
    }
    if let Ok(a) = addr.parse::<std::net::Ipv6Addr>() {
        let s = a.segments()[0];
        return !(a.is_loopback() || (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80);
    }
    false
}

/// Pure evaluation of the configuration texts in the order fail2ban reads them (jail.conf, jail.d/*.conf, jail.local,
/// jail.d/*.local). `complete`: all files were readable (otherwise `parsed` stays false).
pub fn fail2ban_state(files: &[(&str, &str)], ssh_ports: &[u16], complete: bool) -> Fail2ban {
    use std::collections::BTreeMap;
    let mut default: BTreeMap<String, String> = BTreeMap::new();
    let mut jails: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut parsed = complete;
    for (_name, text) in files {
        let mut section = String::new();
        let mut last_key: Option<String> = None;
        for raw in text.lines() {
            if raw.trim().is_empty() {
                continue;
            }
            // continuation line (indented) belongs to the previous value
            if (raw.starts_with(' ') || raw.starts_with('\t')) && !raw.trim_start().starts_with(['#', ';']) {
                if let (Some(k), true) = (&last_key, !section.is_empty()) {
                    let map = if section.eq_ignore_ascii_case("DEFAULT") { &mut default } else { jails.entry(section.clone()).or_default() };
                    if let Some(v) = map.get_mut(k) {
                        v.push(' ');
                        v.push_str(raw.trim());
                    }
                }
                continue;
            }
            let l = raw.trim();
            if l.starts_with('#') || l.starts_with(';') {
                continue;
            }
            if let Some(rest) = l.strip_prefix('[') {
                section = rest.split(']').next().unwrap_or("").trim().to_string();
                last_key = None;
                continue;
            }
            let Some((k, v)) = l.split_once(['=', ':']) else { continue };
            let k = k.trim().to_lowercase();
            // inline comment: " ;" or " #"
            let mut v = v.trim().to_string();
            for pat in [" ;", " #"] {
                if let Some(i) = v.find(pat) {
                    v.truncate(i);
                }
            }
            let v = v.trim().to_string();
            if section.eq_ignore_ascii_case("INCLUDES") {
                // a file outside /etc/fail2ban is not followed: no reliable statement
                if (k == "before" || k == "after") && v.split_whitespace().any(|p| p.starts_with('/') && !p.starts_with("/etc/fail2ban/")) {
                    parsed = false;
                }
                continue;
            }
            if section.is_empty() {
                continue;
            }
            last_key = Some(k.clone());
            let map = if section.eq_ignore_ascii_case("DEFAULT") { &mut default } else { jails.entry(section.clone()).or_default() };
            map.insert(k, v);
        }
    }
    let truthy = |v: &str| matches!(v.trim().to_lowercase().as_str(), "true" | "yes" | "1" | "on");
    let def_enabled = default.get("enabled").map(|v| truthy(v)).unwrap_or(false);
    let mut out = Fail2ban { present: !files.is_empty(), parsed, ..Default::default() };
    let mut ignore: Vec<String> = default.get("ignoreip").map(|v| v.split_whitespace().map(str::to_string).collect()).unwrap_or_default();
    for (name, kv) in &jails {
        if !kv.get("enabled").map(|v| truthy(v)).unwrap_or(def_enabled) {
            continue;
        }
        out.enabled_jails += 1;
        if let Some(v) = kv.get("ignoreip") {
            ignore.extend(v.split_whitespace().map(str::to_string));
        }
        let name_l = name.to_lowercase();
        let filter = kv.get("filter").map(|v| v.to_lowercase()).unwrap_or_default();
        let port = kv.get("port").map(|v| v.to_lowercase()).unwrap_or_default();
        let port_ssh = port.split([',', ' ']).filter(|p| !p.is_empty()).any(|p| {
            p == "ssh" || p == "22" || p.parse::<u16>().map(|n| ssh_ports.contains(&n)).unwrap_or(false)
        });
        if name_l.contains("ssh") || filter.contains("ssh") || port_ssh {
            out.ssh_jail = true;
        }
    }
    out.ignoreip_wide = ignore.iter().any(|t| ignoreip_wide_token(t));
    out
}

/// Read the fail2ban configuration below `root` (see [`fail2ban_state`]). Missing directory: `present` only if the program exists.
pub fn fail2ban(root: &str) -> Fail2ban {
    let root = root.trim_end_matches('/');
    let base = format!("{root}/etc/fail2ban");
    let program = ["/usr/bin/fail2ban-server", "/usr/sbin/fail2ban-server", "/usr/local/bin/fail2ban-server"]
        .iter()
        .any(|p| std::fs::symlink_metadata(format!("{root}{p}")).is_ok());
    let conf_ok = |p: &str| std::fs::symlink_metadata(p).map(|m| m.file_type().is_file()).unwrap_or(false);
    if !conf_ok(&format!("{base}/jail.conf")) && !conf_ok(&format!("{base}/jail.local")) {
        return Fail2ban { present: program, ..Default::default() };
    }
    let mut paths: Vec<String> = vec![format!("{base}/jail.conf")];
    let mut complete = true;
    let list = |ext: &str, paths: &mut Vec<String>, complete: &mut bool| {
        let Ok(rd) = std::fs::read_dir(format!("{base}/jail.d")) else { return };
        let mut v: Vec<String> = rd.flatten().take(F2B_FILES_MAX + 1).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(ext) && !n.starts_with('.')).collect();
        v.sort();
        if v.len() > F2B_FILES_MAX {
            *complete = false;
            v.truncate(F2B_FILES_MAX);
        }
        paths.extend(v.into_iter().map(|n| format!("{base}/jail.d/{n}")));
    };
    list(".conf", &mut paths, &mut complete);
    paths.push(format!("{base}/jail.local"));
    list(".local", &mut paths, &mut complete);
    let mut texts: Vec<(String, String)> = Vec::new();
    for p in paths {
        match std::fs::symlink_metadata(&p) {
            Err(_) => continue, // file simply not there (jail.local is optional)
            Ok(m) if m.file_type().is_symlink() => {
                // symlinks are common for jail.d snippets (Ansible); follow only to regular files
                match std::fs::metadata(&p) {
                    Ok(m2) if m2.is_file() && m2.len() <= F2B_FILE_MAX => {}
                    _ => {
                        complete = false;
                        continue;
                    }
                }
            }
            Ok(m) if !m.is_file() || m.len() > F2B_FILE_MAX => {
                complete = false;
                continue;
            }
            Ok(_) => {}
        }
        match std::fs::read(&p) {
            Ok(b) => texts.push((p, String::from_utf8_lossy(&b).into_owned())),
            Err(_) => complete = false,
        }
    }
    if texts.is_empty() {
        return Fail2ban { present: true, ..Default::default() };
    }
    let refs: Vec<(&str, &str)> = texts.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let ports = ssh(root).ports;
    // without jail.conf (only jail.local) the packaged defaults are missing: no reliable statement
    let has_conf = texts.iter().any(|(p, _)| p.ends_with("/jail.conf"));
    // a daemon started with its own configuration folder (`-c`, `--conf`): /etc/fail2ban is not what it uses
    fail2ban_state(&refs, &ports, complete && has_conf && !fail2ban_custom_conf(root))
}

/// A running `fail2ban-server` that was started with `-c <dir>` / `--conf <dir>` (or `--conf=<dir>`): reads `comm` of the
/// processes (at most 20 000) and the first 4 KiB of the command line of a match. Missing `/proc`: no.
fn fail2ban_custom_conf(root: &str) -> bool {
    use std::io::Read;
    let Ok(rd) = std::fs::read_dir(format!("{}/proc", root.trim_end_matches('/'))) else { return false };
    for e in rd.flatten().take(20_000) {
        if !e.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if std::fs::read_to_string(e.path().join("comm")).map(|c| c.trim() == "fail2ban-server").unwrap_or(false) {
            let mut buf = Vec::new();
            if let Ok(f) = std::fs::File::open(e.path().join("cmdline")) {
                let _ = f.take(4096).read_to_end(&mut buf);
            }
            let args: Vec<String> = buf.split(|b| *b == 0).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
            if args.iter().any(|a| a == "-c" || a.starts_with("--conf") || (a.starts_with("-c") && a.len() > 2 && !a.starts_with("--"))) {
                return true;
            }
        }
    }
    false
}

/// modprobe.d content → (usb-storage blocked via `install … /bin/false|true`, only blacklisted)
pub fn modprobe_blocks(conf: &str) -> (bool, bool) {
    let mut blocked = false;
    let mut blacklisted = false;
    for l in conf.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
        let w: Vec<&str> = l.split_whitespace().collect();
        let is_usb = |m: &str| m == "usb-storage" || m == "usb_storage";
        match w.as_slice() {
            ["install", m, cmd, ..] if is_usb(m) && (cmd.ends_with("/false") || cmd.ends_with("/true")) => blocked = true,
            ["blacklist", m] if is_usb(m) => blacklisted = true,
            _ => {}
        }
    }
    (blocked, blacklisted)
}

/// Compare kernel versions numerically: "6.8.0-49-generic" → [6, 8, 0, 49]
pub fn version_key(v: &str) -> Vec<u64> {
    v.split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty()).filter_map(|s| s.parse().ok()).collect()
}

#[cfg(test)]
mod tests {

    #[test]
    fn usb_storage_blocking() {
        assert_eq!(modprobe_blocks("install usb-storage /bin/false
install uas /bin/false
"), (true, false));
        assert_eq!(modprobe_blocks("install usb_storage /bin/true"), (true, false));
        assert_eq!(modprobe_blocks("blacklist usb-storage
"), (false, true));
        assert_eq!(modprobe_blocks("# install usb-storage /bin/false
blacklist pcspkr"), (false, false));
        assert_eq!(modprobe_blocks("install usb-storage /sbin/modprobe --ignore-install usb-storage"), (false, false), "not a block");
    }

    use super::*;

    #[test]
    fn sshd_first_value_wins_and_includes() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().to_str().unwrap();
        std::fs::create_dir_all(format!("{r}/etc/ssh/sshd_config.d")).unwrap();
        std::fs::write(format!("{r}/etc/ssh/sshd_config.d/50-cloud.conf"), "PasswordAuthentication yes\nPermitRootLogin yes\n").unwrap();
        std::fs::write(
            format!("{r}/etc/ssh/sshd_config"),
            "Include /etc/ssh/sshd_config.d/*.conf\nPort 2222\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch User backup\n  PasswordAuthentication yes\n",
        )
        .unwrap();
        let s = ssh(r);
        assert!(s.present);
        assert!(s.password_authentication); // Include is at the top → wins (as in Ubuntu cloud images)
        assert_eq!(s.permit_root_login, "yes");
        assert!(!s.kbd_interactive_authentication);
        assert_eq!(s.ports, vec![2222]);
        assert_eq!(s.use_pam, None, "UsePAM not set: unknown");
    }

    fn pw_of(conf: &str, pam: Option<&str>) -> Ssh {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().to_str().unwrap();
        std::fs::create_dir_all(format!("{r}/etc/ssh/sshd_config.d")).unwrap();
        std::fs::write(format!("{r}/etc/ssh/sshd_config"), conf).unwrap();
        if let Some(p) = pam {
            std::fs::create_dir_all(format!("{r}/etc/pam.d")).unwrap();
            std::fs::write(format!("{r}/etc/pam.d/sshd"), p).unwrap();
        }
        ssh(r)
    }

    #[test]
    fn password_possible_corpora() {
        let kbd_yes = "PasswordAuthentication no\nKbdInteractiveAuthentication yes\nUsePAM yes\n";
        // Ubuntu default
        assert!(pw_of("Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\nUsePAM yes\n", None).password_possible);
        assert!(pw_of("# nothing\n", None).password_possible, "defaults: password possible");
        // everything off (also with the old name of the kbd switch)
        assert!(!pw_of("PasswordAuthentication no\nKbdInteractiveAuthentication no\n", None).password_possible);
        assert!(!pw_of("PasswordAuthentication no\nChallengeResponseAuthentication no\n", None).password_possible);
        // kbd + PAM without AuthenticationMethods
        assert!(pw_of(kbd_yes, None).password_possible);
        // UsePAM unset: unknown, conservative
        assert!(pw_of("PasswordAuthentication no\nKbdInteractiveAuthentication yes\n", None).password_possible);
        // UsePAM no: kbd gives no password
        assert!(!pw_of("PasswordAuthentication no\nKbdInteractiveAuthentication yes\nUsePAM no\n", None).password_possible);
        // key AND PAM step
        let s = pw_of(&format!("{kbd_yes}AuthenticationMethods publickey,keyboard-interactive:pam\n"), None);
        assert!(!s.password_possible);
        assert_eq!(s.authentication_methods.as_deref(), Some("publickey,keyboard-interactive:pam"));
        assert!(s.kbd_interactive_authentication, "raw flags stay as before");
        let s = pw_of(&format!("{kbd_yes}AuthenticationMethods PublicKey,Keyboard-Interactive\n"), None);
        assert!(!s.password_possible);
        assert_eq!(s.authentication_methods.as_deref(), Some("publickey,keyboard-interactive"), "lower-case");
        assert!(!pw_of("PasswordAuthentication yes\nAuthenticationMethods publickey,password\n", None).password_possible);
        assert!(!pw_of("PasswordAuthentication yes\nAuthenticationMethods publickey\n", None).password_possible);
        // two alternatives: key OR password
        assert!(pw_of("PasswordAuthentication yes\nAuthenticationMethods publickey password\n", None).password_possible);
        // all alternatives need the key
        assert!(!pw_of("PasswordAuthentication yes\nKbdInteractiveAuthentication yes\nAuthenticationMethods publickey,password publickey,keyboard-interactive\n", None).password_possible);
        // one alternative without a key
        assert!(pw_of("PasswordAuthentication yes\nAuthenticationMethods publickey,password keyboard-interactive\n", None).password_possible);
        assert!(pw_of("PasswordAuthentication yes\nAuthenticationMethods any\n", None).password_possible);
        // '=' notation and quotes
        let s = pw_of("PasswordAuthentication=yes\nAuthenticationMethods = \"publickey,password\"\n", None);
        assert!(s.password_authentication && !s.password_possible);
        assert_eq!(s.authentication_methods.as_deref(), Some("publickey,password"));
        // comments
        let s = pw_of("PasswordAuthentication yes\n#AuthenticationMethods publickey\n", None);
        assert!(s.password_possible && s.authentication_methods.is_none());
        // Match blocks do not count
        assert!(pw_of("PasswordAuthentication yes\nMatch User x\n  AuthenticationMethods publickey\n", None).password_possible);
        // ... but a Match block that allows passwords makes a password possible (the global fields stay as configured)
        let s = pw_of("PasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch User x\n  PasswordAuthentication yes\n", None);
        assert!(s.password_possible && !s.password_authentication);
        assert!(!pw_of("PasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch User x\n  PasswordAuthentication no\n  X11Forwarding yes\n", None).password_possible);
        assert!(!pw_of("PasswordAuthentication no\nKbdInteractiveAuthentication no\n", None).password_possible);
    }

    #[test]
    fn password_possible_include_and_otp() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().to_str().unwrap();
        std::fs::create_dir_all(format!("{r}/etc/ssh/sshd_config.d")).unwrap();
        std::fs::write(format!("{r}/etc/ssh/sshd_config.d/10-keys.conf"), "AuthenticationMethods publickey,password\n").unwrap();
        std::fs::write(format!("{r}/etc/ssh/sshd_config"), "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\nAuthenticationMethods any\n").unwrap();
        let s = ssh(r);
        assert!(!s.password_possible, "first value (from the Include) wins");
        assert_eq!(s.authentication_methods.as_deref(), Some("publickey,password"));
        // PAM one-time code: kbd is more than a password
        let kbd = "PasswordAuthentication no\nKbdInteractiveAuthentication yes\nUsePAM yes\n";
        assert!(!pw_of(kbd, Some("auth required pam_google_authenticator.so\n@include common-auth\n")).password_possible);
        assert!(pw_of(kbd, Some("@include common-auth\n")).password_possible);
        // PasswordAuthentication yes stays a password even with a PAM second factor
        assert!(pw_of("PasswordAuthentication yes\nUsePAM yes\n", Some("auth required pam_oath.so\n")).password_possible);
    }

    #[test]
    fn long_authentication_methods_are_cut() {
        let long = "publickey ".repeat(100);
        let s = pw_of(&format!("PasswordAuthentication yes\nAuthenticationMethods {long}\n"), None);
        assert!(s.authentication_methods.unwrap().chars().count() <= 256);
    }

    #[test]
    fn sshd_use_pam_value() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().to_str().unwrap();
        std::fs::create_dir_all(format!("{r}/etc/ssh")).unwrap();
        std::fs::write(format!("{r}/etc/ssh/sshd_config"), "UsePAM no
").unwrap();
        assert_eq!(ssh(r).use_pam, Some(false));
        std::fs::write(format!("{r}/etc/ssh/sshd_config"), "UsePAM yes
Match User x
 UsePAM no
").unwrap();
        assert_eq!(ssh(r).use_pam, Some(true), "Match blocks do not count");
    }

    fn proc_with(root: &Path, pid: &str, comm: &str) {
        std::fs::create_dir_all(root.join("proc").join(pid)).unwrap();
        std::fs::write(root.join("proc").join(pid).join("comm"), format!("{comm}\n")).unwrap();
    }

    #[test]
    fn time_sync_daemons() {
        let none = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(none.path().join("proc/1")).unwrap();
        proc_with(none.path(), "1", "systemd");
        proc_with(none.path(), "42", "sshd");
        std::fs::create_dir_all(none.path().join("proc/sys")).unwrap();
        assert_eq!(time_sync(none.path().to_str().unwrap()), TimeSync { daemon: "none".into(), running: false });
        for (comm, want) in [("chronyd", "chrony"), ("systemd-timesyn", "timesyncd"), ("ntpd", "ntpd")] {
            let d = tempfile::tempdir().unwrap();
            proc_with(d.path(), "7", comm);
            assert_eq!(time_sync(d.path().to_str().unwrap()), TimeSync { daemon: want.into(), running: true }, "{comm}");
        }
        // enabled unit, process not (yet) there
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("etc/systemd/system/multi-user.target.wants")).unwrap();
        std::os::unix::fs::symlink("/lib/systemd/system/chrony.service", d.path().join("etc/systemd/system/multi-user.target.wants/chrony.service")).unwrap();
        assert_eq!(time_sync(d.path().to_str().unwrap()), TimeSync { daemon: "chrony".into(), running: false });
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("etc/systemd/system/sysinit.target.wants")).unwrap();
        std::os::unix::fs::symlink("/lib/systemd/system/systemd-timesyncd.service", d.path().join("etc/systemd/system/sysinit.target.wants/systemd-timesyncd.service")).unwrap();
        assert_eq!(time_sync(d.path().to_str().unwrap()).daemon, "timesyncd");
        // a running daemon beats an enabled one; missing /proc and /etc: no panic
        proc_with(d.path(), "9", "ntpd");
        assert_eq!(time_sync(d.path().to_str().unwrap()), TimeSync { daemon: "ntpd".into(), running: true });
        assert_eq!(time_sync("/does/not/exist"), TimeSync { daemon: "none".into(), running: false });
    }

    fn f2b(files: &[(&str, &str)]) -> Fail2ban {
        fail2ban_state(files, &[22], true)
    }

    const JAIL_CONF: &str = "[INCLUDES]\nbefore = paths-debian.conf\n[DEFAULT]\nignoreip = 127.0.0.1/8 ::1\nbantime = 10m\n[sshd]\nport = ssh\nlogpath = %(sshd_log)s\n[apache-auth]\nport = http,https\n";

    #[test]
    fn fail2ban_without_ssh_jail() {
        // only the packaged jail.conf: nothing is enabled (RHEL/EPEL, Arch, Fedora)
        let s = f2b(&[("jail.conf", JAIL_CONF)]);
        assert_eq!(s, Fail2ban { present: true, parsed: true, enabled_jails: 0, ssh_jail: false, ignoreip_wide: false });
        // another jail only
        let s = f2b(&[("jail.conf", JAIL_CONF), ("jail.local", "[recidive]\nenabled = true\n")]);
        assert_eq!((s.enabled_jails, s.ssh_jail), (1, false));
    }

    #[test]
    fn fail2ban_with_ssh_jail() {
        // Debian: jail.d/defaults-debian.conf
        let s = f2b(&[("jail.conf", JAIL_CONF), ("jail.d/defaults-debian.conf", "[sshd]\nenabled = true\n")]);
        assert!(s.ssh_jail && s.enabled_jails == 1);
        // custom jail with filter sshd and a different port
        let s = f2b(&[("jail.conf", JAIL_CONF), ("jail.local", "[ssh-custom]\nenabled = yes\nfilter = sshd\nport = 2222\n")]);
        assert!(s.ssh_jail);
        // port of the configured SSH server only
        let s = fail2ban_state(&[("jail.conf", JAIL_CONF), ("jail.local", "[guard]\nenabled = true\nport = 2222\n")], &[2222], true);
        assert!(s.ssh_jail);
        let s = fail2ban_state(&[("jail.conf", JAIL_CONF), ("jail.local", "[guard]\nenabled = true\nport = 2222\n")], &[22], true);
        assert!(!s.ssh_jail);
        // jail.local after jail.d wins: disabled again
        let s = f2b(&[("jail.conf", JAIL_CONF), ("jail.d/a.conf", "[sshd]\nenabled = true\n"), ("jail.local", "[sshd]\nenabled = false\n")]);
        assert!(!s.ssh_jail && s.enabled_jails == 0);
        // enabled for all jails in [DEFAULT]
        let s = f2b(&[("jail.conf", JAIL_CONF), ("jail.local", "[DEFAULT]\nenabled = true\n")]);
        assert!(s.ssh_jail && s.enabled_jails == 2);
        // inline comment and upper case
        let s = f2b(&[("jail.conf", JAIL_CONF), ("jail.local", "[sshd]\nenabled = True ; on\n")]);
        assert!(s.ssh_jail);
    }

    #[test]
    fn fail2ban_ignoreip() {
        let ip = |v: &str| { let t = format!("[DEFAULT]
ignoreip = {v}
"); f2b(&[("jail.local", t.as_str())]).ignoreip_wide };
        assert!(!ip("127.0.0.1/8 ::1 10.0.0.0/8"));
        assert!(!ip("203.0.113.0/24"));
        assert!(!ip("192.168.0.0/16 172.16.0.0/12"));
        assert!(ip("0.0.0.0/0"));
        assert!(ip("::/0"));
        assert!(ip("127.0.0.1 8.0.0.0/8")); // guard:ok
        assert!(!ip("fd00::/8 fe80::/10"));
        // continuation line
        let s = f2b(&[("jail.local", "[DEFAULT]\nignoreip = 127.0.0.1\n   0.0.0.0/0\n")]);
        assert!(s.ignoreip_wide);
    }

    #[test]
    fn fail2ban_unknown_cases() {
        // includes outside /etc/fail2ban: no statement
        let s = f2b(&[("jail.conf", "[INCLUDES]\nbefore = /opt/x/paths.conf\n[sshd]\n")]);
        assert!(!s.parsed);
        assert!(f2b(&[("jail.conf", "[INCLUDES]\nbefore = paths-debian.conf\n")]).parsed);
        assert!(!fail2ban_state(&[("jail.conf", JAIL_CONF)], &[22], false).parsed);
    }

    /// real distribution packages (fixtures only exist in the local lab: agent/.fx-b7/<distro>/etc/fail2ban); skipped without them
    #[test]
    fn fail2ban_real_distro_files() {
        let base = concat!(env!("CARGO_MANIFEST_DIR"), "/../../.fx-b7");
        for (distro, ssh) in [("debian", true), ("ubuntu", true), ("alpine", true), ("rocky", false), ("fedora", false)] {
            let root = format!("{base}/{distro}");
            if !Path::new(&format!("{root}/etc/fail2ban/jail.conf")).exists() {
                continue;
            }
            let s = fail2ban(&root);
            assert!(s.present && s.parsed, "{distro}: {s:?}");
            assert_eq!(s.ssh_jail, ssh, "{distro}: {s:?}");
            assert!(!s.ignoreip_wide, "{distro}");
            eprintln!("{distro}: {s:?}");
        }
    }

    #[test]
    fn fail2ban_from_disk() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().to_str().unwrap();
        assert_eq!(fail2ban(r), Fail2ban::default(), "not installed: all false");
        std::fs::create_dir_all(format!("{r}/etc/fail2ban/jail.d")).unwrap();
        std::fs::write(format!("{r}/etc/fail2ban/jail.conf"), JAIL_CONF).unwrap();
        std::fs::write(format!("{r}/etc/fail2ban/jail.d/defaults-debian.conf"), "[sshd]\nenabled = true\n").unwrap();
        let s = fail2ban(r);
        assert!(s.present && s.parsed && s.ssh_jail);
        // daemon with the usual command line: still readable; with its own configuration folder: no statement
        proc_with(d.path(), "812", "fail2ban-server");
        std::fs::write(d.path().join("proc/812/cmdline"), b"/usr/bin/python3\0/usr/bin/fail2ban-server\0-xf\0start\0").unwrap();
        assert!(fail2ban(r).parsed);
        std::fs::write(d.path().join("proc/812/cmdline"), b"/usr/bin/fail2ban-server\0-c\0/opt/f2b\0-xf\0start\0").unwrap();
        assert!(!fail2ban(r).parsed);
        std::fs::write(d.path().join("proc/812/cmdline"), b"/usr/bin/fail2ban-server\0--conf=/opt/f2b\0").unwrap();
        assert!(!fail2ban(r).parsed);
        std::fs::remove_dir_all(d.path().join("proc")).unwrap();
        // jail.local without jail.conf: no statement
        let d2 = tempfile::tempdir().unwrap();
        let r2 = d2.path().to_str().unwrap();
        std::fs::create_dir_all(format!("{r2}/etc/fail2ban")).unwrap();
        std::fs::write(format!("{r2}/etc/fail2ban/jail.local"), "[sshd]\nenabled = true\n").unwrap();
        let s = fail2ban(r2);
        assert!(s.present && !s.parsed);
        // oversized file and too many files: parsed = false
        std::fs::write(format!("{r}/etc/fail2ban/jail.d/big.conf"), vec![b'#'; 300 * 1024]).unwrap();
        assert!(!fail2ban(r).parsed);
        std::fs::remove_file(format!("{r}/etc/fail2ban/jail.d/big.conf")).unwrap();
        for i in 0..45 {
            std::fs::write(format!("{r}/etc/fail2ban/jail.d/x{i:02}.conf"), "").unwrap();
        }
        assert!(!fail2ban(r).parsed);
    }

    #[test]
    fn sshd_defaults() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().to_str().unwrap();
        std::fs::create_dir_all(format!("{r}/etc/ssh")).unwrap();
        std::fs::write(format!("{r}/etc/ssh/sshd_config"), "# empty\n").unwrap();
        let s = ssh(r);
        assert_eq!(s.permit_root_login, "prohibit-password");
        assert!(s.password_authentication);
        assert_eq!(s.ports, vec![22]);
        assert!(!ssh("/does/not/exist").present);
    }

    #[test]
    fn kernel_order() {
        let mut v = vec!["6.8.0-49-generic", "6.8.0-100-generic", "6.8.0-9-generic"];
        v.sort_by(|a, b| version_key(a).cmp(&version_key(b)));
        assert_eq!(v.last().unwrap(), &"6.8.0-100-generic");
    }
}
