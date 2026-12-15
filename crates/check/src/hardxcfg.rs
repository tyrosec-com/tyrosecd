//! Package C, part 2: recommendations from service configuration files (sshd, web server cipher lists, MySQL/MariaDB,
//! SNMP). Same rules as `hardx`: read only, size and file count limits, `Info` severity, category `Hardening`, no
//! statement when the component or file is not there. Only what is written **explicitly** is judged – the defaults of a
//! distribution or of a software version are not guessed (no `sshd -T`, no program is started).

use std::collections::HashMap;

use tyrosd_core::fsutil;

use crate::hardx::{active_lines, backup_name, hint, Env};
use crate::protect::Hit;

const MAX_FILES: usize = 300;
const MAX_TOTAL: usize = 2 << 20;
/// A web server configuration file above this size is not read (real ones are a few KB)
const WEB_FILE_MAX: u64 = 128 * 1024;

/// ASCII case-insensitive search of `needle` (lower case) in bytes, without a copy
fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w.iter().zip(needle).all(|(a, b)| a.to_ascii_lowercase() == *b))
}

// ---------------------------------------------------------------- sshd

/// Global settings of sshd (first value wins, like sshd; everything after a `Match` line is conditional and ignored)
pub fn sshd_settings(e: &Env) -> Option<HashMap<String, String>> {
    let mut map: HashMap<String, String> = HashMap::new();
    let mut budget = 40;
    let main = e.conf("/etc/ssh/sshd_config")?;
    read_sshd(e, &main, &mut map, &mut budget, 0);
    Some(map)
}

fn read_sshd(e: &Env, text: &str, map: &mut HashMap<String, String>, budget: &mut usize, depth: usize) {
    for l in active_lines(text) {
        let (k, v) = match l.split_once(|c: char| c.is_whitespace() || c == '=') {
            Some((k, v)) => (k.to_ascii_lowercase(), v.trim_start_matches(|c: char| c.is_whitespace() || c == '=').trim().trim_matches('"').to_string()),
            None => continue,
        };
        match k.as_str() {
            "match" => return,
            "include" => {
                if depth >= 3 {
                    continue;
                }
                for pat in v.split_whitespace() {
                    let pat = if pat.starts_with('/') { pat.to_string() } else { format!("/etc/ssh/{pat}") };
                    let Some((dir, file)) = pat.rsplit_once('/') else { continue };
                    let names: Vec<String> = if file.contains('*') {
                        let (pre, post) = file.split_once('*').unwrap_or((file, ""));
                        e.names(dir, 100).into_iter().filter(|n| n.starts_with(pre) && n.ends_with(post) && !backup_name(n)).collect()
                    } else {
                        vec![file.to_string()]
                    };
                    for n in names {
                        if *budget == 0 {
                            return;
                        }
                        *budget -= 1;
                        if let Some(t) = e.conf(&format!("{dir}/{n}")) {
                            read_sshd(e, &t, map, budget, depth + 1);
                        }
                    }
                }
            }
            _ => {
                map.entry(k).or_insert(v);
            }
        }
    }
}

/// sshd time value ("120", "2m", "1m30s", "1h") in seconds
pub fn ssh_seconds(v: &str) -> Option<u64> {
    let mut total = 0u64;
    let mut num = String::new();
    for c in v.trim().chars() {
        if c.is_ascii_digit() {
            num.push(c);
        } else {
            let n: u64 = num.parse().ok()?;
            num.clear();
            total += n * match c.to_ascii_lowercase() {
                's' => 1,
                'm' => 60,
                'h' => 3600,
                'd' => 86_400,
                'w' => 604_800,
                _ => return None,
            };
        }
    }
    if !num.is_empty() {
        total += num.parse::<u64>().ok()?;
    }
    Some(total)
}

fn yes(v: Option<&String>) -> bool {
    v.is_some_and(|v| v.eq_ignore_ascii_case("yes"))
}

fn no(v: Option<&String>) -> bool {
    v.is_some_and(|v| v.eq_ignore_ascii_case("no"))
}

/// Weak algorithm names in an sshd list (`+name` appends, `-name` removes and is ignored)
pub fn weak_ssh_algos(kind: &str, list: &str) -> Vec<String> {
    list.split(',')
        .map(str::trim)
        .filter(|a| !a.starts_with('-'))
        .map(|a| a.trim_start_matches(['+', '^']))
        .filter(|a| match kind {
            "ciphers" => a.contains("-cbc") || a.starts_with("arcfour"),
            "macs" => a.starts_with("hmac-md5") || a.starts_with("umac-64") || matches!(*a, "hmac-sha1-96" | "hmac-ripemd160"),
            _ => matches!(*a, "diffie-hellman-group1-sha1" | "diffie-hellman-group-exchange-sha1"),
        })
        .map(str::to_string)
        .collect()
}

pub fn ssh(e: &Env) -> Vec<Hit> {
    let Some(s) = sshd_settings(e) else { return Vec::new() };
    let mut out = Vec::new();
    let path = "/etc/ssh/sshd_config";
    // attempts and grace time
    let mut lim: Vec<String> = Vec::new();
    if let Some(n) = s.get("maxauthtries").and_then(|v| v.parse::<u32>().ok()) {
        if n > 6 {
            lim.push(format!("MaxAuthTries {n}"));
        }
    }
    if let Some(t) = s.get("logingracetime").and_then(|v| ssh_seconds(v)) {
        if t == 0 || t > 120 {
            lim.push(if t == 0 { "LoginGraceTime 0 (no limit)".to_string() } else { format!("LoginGraceTime {t}s") });
        }
    }
    if !lim.is_empty() {
        out.push(hint("hint_ssh_limits", format!("SSH allows very many login attempts or very long waits: {}", lim.join(", ")), path,
            "Every open, unauthenticated connection and every extra password attempt costs the server resources and helps guessing attacks; the defaults (6 attempts, 120 seconds) are already generous.",
            "MaxAuthTries 4 (or 6) and LoginGraceTime 30 in /etc/ssh/sshd_config (or a file in /etc/ssh/sshd_config.d), then systemctl reload sshd.",
            "users or tools that offer many SSH keys from an agent (each key counts as one attempt) get 'Too many authentication failures'; set IdentitiesOnly yes on the client. A slow, high-latency login with a very short grace time can time out."));
    }
    // forwarding
    let mut fw: Vec<&str> = Vec::new();
    if s.get("gatewayports").is_some_and(|v| v.eq_ignore_ascii_case("yes") || v.eq_ignore_ascii_case("clientspecified")) {
        fw.push("GatewayPorts");
    }
    if s.get("permittunnel").is_some_and(|v| !v.eq_ignore_ascii_case("no")) {
        fw.push("PermitTunnel");
    }
    if yes(s.get("x11forwarding")) {
        fw.push("X11Forwarding");
    }
    if !fw.is_empty() {
        out.push(hint("hint_ssh_forwarding", format!("SSH allows more forwarding than a web server needs: {}", fw.join(", ")), path,
            "GatewayPorts publishes ports opened through an SSH tunnel to the whole network, PermitTunnel allows layer-2/3 tunnels and X11Forwarding exposes the X11 channel of the administrator's desktop to the server. A stolen login can use each of them to reach other systems.",
            "set 'GatewayPorts no', 'PermitTunnel no' and 'X11Forwarding no' (and 'AllowTcpForwarding no' if nobody tunnels through this server), then systemctl reload sshd.",
            "administrators who tunnel a database or admin panel through the server (ssh -L/-R/-D), run graphical programs over ssh -X or use a VPN over SSH lose that; allow it per user with a Match block instead."));
    }
    // weak algorithms
    let mut weak: Vec<String> = Vec::new();
    for (key, kind) in [("ciphers", "ciphers"), ("macs", "macs"), ("kexalgorithms", "kex")] {
        if let Some(v) = s.get(key) {
            weak.extend(weak_ssh_algos(kind, v));
        }
    }
    if s.get("protocol").is_some_and(|v| v.split(',').any(|p| p.trim() == "1")) {
        weak.push("Protocol 1".into());
    }
    if !weak.is_empty() {
        weak.sort();
        weak.dedup();
        out.push(hint("hint_ssh_crypto", format!("SSH explicitly allows weak algorithms: {}", weak.iter().take(4).cloned().collect::<Vec<_>>().join(", ")), path,
            "These ciphers, MACs or key exchanges are broken or too weak (CBC modes, arcfour, MD5, SHA-1 key exchange, protocol 1); an attacker who records traffic can attack them.",
            "remove them from Ciphers/MACs/KexAlgorithms (or delete the lines to use the defaults of the installed OpenSSH), then systemctl reload sshd; test a second login before closing the first session.",
            "very old SSH clients, network devices and backup/deploy tools that only support these algorithms can no longer connect – update the client or allow the algorithm for one Match block."));
    }
    // legacy authentication
    let mut leg: Vec<&str> = Vec::new();
    if yes(s.get("permitemptypasswords")) {
        leg.push("PermitEmptyPasswords yes");
    }
    if yes(s.get("hostbasedauthentication")) {
        leg.push("HostbasedAuthentication yes");
    }
    if no(s.get("ignorerhosts")) {
        leg.push("IgnoreRhosts no");
    }
    if s.get("permituserenvironment").is_some_and(|v| !v.eq_ignore_ascii_case("no")) {
        leg.push("PermitUserEnvironment");
    }
    if no(s.get("strictmodes")) {
        leg.push("StrictModes no");
    }
    if !leg.is_empty() {
        out.push(hint("hint_ssh_legacy_auth", format!("SSH allows weak login methods: {}", leg.join(", ")), path,
            "Accounts without a password, trust between hosts, .rhosts files, user-controlled environment variables or unchecked key file permissions let an attacker log in or run code more easily.",
            "set PermitEmptyPasswords no, HostbasedAuthentication no, IgnoreRhosts yes, PermitUserEnvironment no and StrictModes yes (or remove the lines: those are the defaults), then systemctl reload sshd.",
            "set-ups that rely on host based trust or on environment variables in ~/.ssh/environment stop working; accounts that really have an empty password can no longer log in over SSH (set a password or a key first)."));
    }
    out
}

// ---------------------------------------------------------------- web server cipher lists

/// Weak items in an OpenSSL cipher string (`!`/`-` negations are the good case and are skipped)
pub fn weak_ciphers(list: &str) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for tok in list.split([':', ' ', ',']) {
        let t = tok.trim().trim_matches(['"', '\'', ';']);
        if t.is_empty() || t.starts_with('!') || t.starts_with('-') {
            continue;
        }
        let t = t.trim_start_matches('+');
        let u = t.to_ascii_uppercase();
        let bad = u.contains("RC4") || u.contains("3DES") || u.contains("DES-CBC") || u.contains("EXPORT") || u.starts_with("EXP") && u.contains("DES")
            || matches!(u.as_str(), "NULL" | "ANULL" | "ENULL" | "LOW" | "MD5" | "DES" | "ADH" | "AECDH" | "EXP" | "EXPORT40");
        if bad && !v.contains(&u) {
            v.push(u);
        }
    }
    v
}

fn web_files(e: &Env, root: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_string()];
    while let Some(d) = stack.pop() {
        for n in e.names(&d, 200) {
            if matches!(n.as_str(), "sites-available" | "mods-available" | "conf-available" | "modules" | "snippets-available") || backup_name(&n) {
                continue;
            }
            let p = format!("{d}/{n}");
            let Ok(m) = std::fs::symlink_metadata(e.p(&p)) else { continue };
            if m.is_dir() {
                if stack.len() < 200 && p.matches('/').count() < 7 {
                    stack.push(p);
                }
            } else if out.len() < MAX_FILES {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// nginx `ssl_ciphers` / Apache `SSLCipherSuite` that list weak ciphers explicitly
pub fn web_ciphers(e: &Env) -> Vec<Hit> {
    let mut found: Vec<(String, &'static str, Vec<String>)> = Vec::new();
    let mut total = 0usize;
    for (root, server) in [("/etc/nginx", "nginx"), ("/etc/apache2", "Apache"), ("/etc/httpd", "Apache"), ("/etc/openlitespeed", "OpenLiteSpeed")] {
        if !e.is_dir(root) {
            continue;
        }
        for f in web_files(e, root) {
            if total > MAX_TOTAL {
                break;
            }
            let name = f.rsplit('/').next().unwrap_or("");
            // data files of the servers (MIME tables, magic, parameter lists) never hold the directive
            if name == "magic" || name.ends_with(".types") || name.ends_with("_params") || name.starts_with("koi-") || name.starts_with("win-") {
                continue;
            }
            // read as bytes and look for the directive without a copy; only a file that has it is turned into text
            let Some(bytes) = fsutil::safe_read(e.p(&f), WEB_FILE_MAX) else { continue };
            total += bytes.len();
            if !(contains_ci(&bytes, b"ssl_ciphers") || contains_ci(&bytes, b"sslciphersuite")) {
                continue;
            }
            let t = String::from_utf8_lossy(&bytes);
            for l in active_lines(&t) {
                let low = l.to_ascii_lowercase();
                let rest = if let Some(r) = low.strip_prefix("ssl_ciphers") {
                    Some(&l[l.len() - r.len()..])
                } else {
                    low.strip_prefix("sslciphersuite").map(|r| &l[l.len() - r.len()..])
                };
                if let Some(r) = rest {
                    let w = weak_ciphers(r.trim().trim_end_matches(';'));
                    if !w.is_empty() {
                        found.push((f.clone(), server, w));
                    }
                }
            }
        }
    }
    let Some((file, server, w)) = found.first().cloned() else { return Vec::new() };
    vec![hint("hint_web_ciphers", format!("Web server allows weak TLS ciphers: {server}"), file,
        format!("The cipher list names {} explicitly. These ciphers are broken or very weak (RC4, 3DES, export grade, NULL, MD5) and are flagged by every TLS scanner; they matter for payment and login pages.", w.iter().take(4).cloned().collect::<Vec<_>>().join(", ")).as_str(),
        "use a modern list (nginx: ssl_ciphers HIGH:!aNULL:!MD5:!3DES:!RC4; Apache: SSLCipherSuite HIGH:!aNULL:!MD5:!3DES:!RC4 – or the Mozilla 'intermediate' profile), then nginx -t / apachectl configtest and reload.",
        "very old clients (Windows XP, Android 2.x, Java 6, old payment or IoT devices) can no longer open the site over HTTPS; check the access log for such clients before the change.")]
}

// ---------------------------------------------------------------- MySQL / MariaDB

fn truthy(v: &str) -> bool {
    matches!(v.trim().trim_matches(['"', '\'']).to_ascii_lowercase().as_str(), "1" | "on" | "true" | "yes")
}

/// `local_infile` switched on or `secure_file_priv` set to the empty string in the server configuration
pub fn mysql_file(e: &Env) -> Vec<Hit> {
    let mut files: Vec<String> = vec!["/etc/my.cnf".into(), "/etc/mysql/my.cnf".into(), "/etc/mysql/mariadb.cnf".into()];
    for d in ["/etc/mysql/conf.d", "/etc/mysql/mysql.conf.d", "/etc/mysql/mariadb.conf.d", "/etc/my.cnf.d"] {
        files.extend(e.names(d, 60).into_iter().filter(|n| n.ends_with(".cnf") && !backup_name(n)).map(|n| format!("{d}/{n}")));
    }
    let mut local: Option<String> = None;
    let mut sfp: Option<String> = None;
    for f in &files {
        let Some(t) = e.conf(f) else { continue };
        let mut server = false;
        for l in active_lines(&t) {
            if l.starts_with('[') {
                let sec = l.trim_matches(['[', ']']).to_ascii_lowercase();
                server = matches!(sec.as_str(), "mysqld" | "server" | "mariadb" | "mariadbd" | "mysqld_safe") || sec.starts_with("mariadb-");
                continue;
            }
            if !server {
                continue;
            }
            let (k, v) = l.split_once('=').map(|(k, v)| (k.trim(), v.split('#').next().unwrap_or("").trim())).unwrap_or((l, ""));
            let k = k.replace('-', "_");
            if k == "local_infile" && (v.is_empty() || truthy(v)) {
                local = Some(f.clone());
            }
            if k == "secure_file_priv" && v.trim_matches(['"', '\'']).is_empty() {
                sfp = Some(f.clone());
            }
        }
    }
    let mut what: Vec<&str> = Vec::new();
    let mut path = String::new();
    if let Some(f) = &local {
        what.push("local_infile is on");
        path = f.clone();
    }
    if let Some(f) = &sfp {
        what.push("secure_file_priv is empty");
        if path.is_empty() {
            path = f.clone();
        }
    }
    if what.is_empty() {
        return Vec::new();
    }
    vec![hint("hint_mysql_file", "MySQL/MariaDB may read and write files on the server", path,
        format!("Found: {}. With these settings a SQL injection in any website can read server files (LOAD DATA LOCAL, LOAD_FILE) or write files (SELECT … INTO OUTFILE) – the usual way from an injection to a web shell.", what.join(", ")).as_str(),
        "remove 'local_infile = 1' (the default is off in current versions) and set secure_file_priv to a dedicated folder (for example /var/lib/mysql-files) in the [mysqld] section, then restart the database.",
        "imports with LOAD DATA LOCAL (some backup, ETL and CSV-import tools) and exports into other folders stop working; a restart of the database is needed (short downtime).")]
}

// ---------------------------------------------------------------- SNMP

/// SNMP community strings "public"/"private" that answer from anywhere
pub fn snmp_community(e: &Env) -> Vec<Hit> {
    let Some(t) = e.conf("/etc/snmp/snmpd.conf") else { return Vec::new() };
    let mut bad: Vec<String> = Vec::new();
    for l in active_lines(&t) {
        let w: Vec<&str> = l.split_whitespace().collect();
        let (kind, comm, src) = match w.first().map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("rocommunity" | "rwcommunity" | "rocommunity6" | "rwcommunity6") => (w[0].to_string(), w.get(1).copied(), w.get(2).copied()),
            Some("com2sec" | "com2sec6") => (w[0].to_string(), w.get(3).copied(), w.get(2).copied()),
            _ => continue,
        };
        let Some(c) = comm else { continue };
        if !matches!(c.to_ascii_lowercase().as_str(), "public" | "private") {
            continue;
        }
        // restricted to the local machine: not reachable from the network
        let local = src.is_some_and(|s| s == "localhost" || s.starts_with("127.") || s == "::1" || s.starts_with("localhost"));
        if !local {
            bad.push(format!("{kind} {c}"));
        }
    }
    if bad.is_empty() {
        return Vec::new();
    }
    vec![hint("hint_snmp_community", "SNMP answers with the well-known community string 'public' or 'private'", "/etc/snmp/snmpd.conf",
        "Everybody who can reach UDP port 161 can read (and with rwcommunity: change) system data – process list, network interfaces, installed software, routing – using a name every scanner tries first.",
        "use SNMPv3 with a user and a password (net-snmp-create-v3-user), or at least a long random community restricted to the monitoring server's address (rocommunity <secret> <monitoring-ip>); restart snmpd.",
        "monitoring systems that poll with the old community name show the server as down until their configuration is changed; change both sides together.")]
}

pub fn collect(e: &Env) -> Vec<Hit> {
    let mut v = ssh(e);
    v.extend(web_ciphers(e));
    v.extend(mysql_file(e));
    v.extend(snmp_community(e));
    v
}

#[cfg(test)]
#[path = "hardxcfg_tests.rs"]
mod tests;
