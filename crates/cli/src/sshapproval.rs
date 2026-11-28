//! M6 – SSH approval by phone (plan 2026-11-28 "active defence"). A new SSH login is only admitted after a paired
//! phone confirmed it – **before** the session starts (PAM account phase, runs for key logins too).
//!
//! - `/etc/pam.d/sshd` gets one line (`account required pam_exec.so quiet /opt/tyrosecd/bin/tyrosecd pam-check`),
//!   only via `sudo tyrosecd ssh-approval enable` on the server – never from the central server. Console, `su`, `sudo`
//!   are not affected.
//! - `pam-check` asks the running agent over a local socket (`<data_dir>/approve.sock`, root only). If the agent
//!   does not answer, the login is **admitted** (and logged) – nobody is ever locked out by the agent.
//! - The agent sends the request to the central server, which pushes it to the paired phones. The phone signs its
//!   decision (EC P-256 in the hardware keystore); the agent verifies the signature against the keys an admin
//!   confirmed locally (`tyrosecd devices add <code>`). A compromised central server cannot approve a login.
//! - Safe mode (central server unreachable for 10 min or local switch): approval off, logins as without tyrosec.
//!   Before that, a login that cannot be confirmed within 55 s is rejected.
//! - Exceptions without asking: users, source addresses/networks (deploy, backup) – locally and from the central
//!   server. (The SSH key is not known yet in the account phase, so exceptions per key are not possible.)

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::IpAddr;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use tyrosd_proto as pb;

pub const PAM_FILE: &str = "/etc/pam.d/sshd";
const MARK: &str = "# tyrosec ssh approval";
const WAIT: Duration = Duration::from_secs(55);

pub fn pam_line(bin: &str) -> String {
    format!("account required pam_exec.so quiet {bin} pam-check {MARK}")
}

fn socket_path(data_dir: &str) -> String {
    format!("{}/approve.sock", data_dir.trim_end_matches('/'))
}
fn state_path(data_dir: &str) -> String {
    format!("{}/ssh-approval.json", data_dir.trim_end_matches('/'))
}
fn offered_path(data_dir: &str) -> String {
    format!("{}/devices-offered.json", data_dir.trim_end_matches('/'))
}
fn now_s() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Local state: enabled, confirmed devices, exceptions, tested
#[derive(Default, Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct State {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub tested: bool,
    #[serde(default)]
    pub devices: Vec<Device>,
    #[serde(default)]
    pub allow_users: Vec<String>,
    #[serde(default)]
    pub allow_nets: Vec<String>,
}

#[derive(Default, Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Device {
    pub fp: String,
    pub name: String,
    /// SubjectPublicKeyInfo, hex
    pub key: String,
}

pub fn load(data_dir: &str) -> State {
    std::fs::read_to_string(state_path(data_dir)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

pub fn save(data_dir: &str, st: &State) -> Result<()> {
    let p = state_path(data_dir);
    std::fs::write(&p, serde_json::to_string_pretty(st)?).with_context(|| p.clone())?;
    let _ = std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o600));
    Ok(())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).filter_map(|i| u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()).collect()
}

/// Address in one of the networks (`203.0.113.7`, `203.0.113.0/24`, `2001:db8::/32`)
pub fn in_nets(ip: &str, nets: &[String]) -> bool {
    let Ok(ip) = ip.parse::<IpAddr>() else { return false };
    nets.iter().any(|n| {
        let (a, bits) = n.split_once('/').map(|(a, b)| (a, b.parse::<u32>().ok())).unwrap_or((n.as_str(), None));
        let Ok(net) = a.trim().parse::<IpAddr>() else { return false };
        match (ip, net) {
            (IpAddr::V4(x), IpAddr::V4(y)) => {
                let b = bits.unwrap_or(32).min(32);
                let m = if b == 0 { 0 } else { u32::MAX << (32 - b) };
                (u32::from(x) & m) == (u32::from(y) & m)
            }
            (IpAddr::V6(x), IpAddr::V6(y)) => {
                let b = bits.unwrap_or(128).min(128);
                let m = if b == 0 { 0 } else { u128::MAX << (128 - b) };
                (u128::from(x) & m) == (u128::from(y) & m)
            }
            _ => false,
        }
    })
}

/// Requests waiting for a decision: id → (user, rhost, channel)
type Waiter = (String, String, mpsc::Sender<(bool, String)>);
static PENDING: Mutex<Option<HashMap<String, Waiter>>> = Mutex::new(None);
static HOST_ID: OnceLock<String> = OnceLock::new();
/// exceptions from the central server (policy `ssh_approval`)
static CENTRAL_EXC: Mutex<(Vec<String>, Vec<String>)> = Mutex::new((Vec::new(), Vec::new()));

fn random_id() -> String {
    let mut b = [0u8; 12];
    let _ = std::fs::File::open("/dev/urandom").and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b));
    hex(&b)
}

/// Decision for one login (runs in the agent). `send` delivers the request to the central server.
pub fn decide(data_dir: &str, user: &str, rhost: &str, tty: &str, send: &dyn Fn(pb::SshApproval)) -> (bool, &'static str) {
    let st = load(data_dir);
    if !st.enabled || st.devices.is_empty() {
        return (true, "approval not enabled");
    }
    if tyrosd_core::safemode::active() {
        return (true, "safe mode");
    }
    let (cu, cn) = CENTRAL_EXC.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if st.allow_users.iter().chain(cu.iter()).any(|u| u == user) || in_nets(rhost, &[st.allow_nets.clone(), cn].concat()) {
        return (true, "exception");
    }
    let id = random_id();
    let (tx, rx) = mpsc::channel();
    PENDING.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashMap::new).insert(id.clone(), (user.to_string(), rhost.to_string(), tx));
    send(pb::SshApproval { id: id.clone(), user: user.into(), rhost: rhost.into(), tty: tty.into(), requested_at: now_s() });
    let start = Instant::now();
    let r = loop {
        // ask for decisions every 2 s (the fast channel usually wakes the heartbeat earlier)
        tyrosd_transport::sender::WAKE.store(true, std::sync::atomic::Ordering::Relaxed);
        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok((allow, _)) => break (allow, if allow { "approved" } else { "denied" }),
            Err(_) if tyrosd_core::safemode::active() => break (true, "safe mode"),
            Err(_) if start.elapsed() >= WAIT => break (false, "no decision in time"),
            Err(_) => {}
        }
    };
    PENDING.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashMap::new).remove(&id);
    if r.0 && r.1 == "approved" && !st.tested {
        let mut s2 = load(data_dir);
        s2.tested = true;
        let _ = save(data_dir, &s2);
    }
    r
}

/// Decisions from the heartbeat answer: verify the signature against the locally confirmed device keys
pub fn on_replies(data_dir: &str, replies: &[pb::ApprovalReply]) {
    if replies.is_empty() {
        return;
    }
    let st = load(data_dir);
    let host = HOST_ID.get().cloned().unwrap_or_default();
    let mut pending = PENDING.lock().unwrap_or_else(|e| e.into_inner());
    let Some(map) = pending.as_mut() else { return };
    for r in replies {
        let Some((user, rhost, tx)) = map.get(&r.id) else { continue };
        let Some(dev) = st.devices.iter().find(|d| d.fp == r.device_fp) else { continue };
        if (now_s() - r.signed_at).abs() > 300 {
            continue; // stale or replayed decision
        }
        let msg = pb::approval_message(&host, &r.id, user, rhost, r.allow, r.signed_at);
        if tyrosd_transport::approval::verify(&unhex(&dev.key), msg.as_bytes(), &r.signature) {
            let _ = tx.send((r.allow, dev.name.clone()));
        }
    }
}

/// Devices offered by the central server (shown for `tyrosecd devices add`) and exceptions from the policy
pub fn on_ack(data_dir: &str, devices: &[pb::PairedDevice], policy: &serde_json::Value) {
    let v: Vec<serde_json::Value> = devices
        .iter()
        .filter(|d| tyrosd_transport::approval::fingerprint(&d.public_key) == d.fp)
        .map(|d| serde_json::json!({ "fp": d.fp, "name": d.name, "key": hex(&d.public_key) }))
        .collect();
    let _ = std::fs::write(offered_path(data_dir), serde_json::Value::Array(v).to_string());
    let users = policy["ssh_approval"]["allow_users"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    let nets = policy["ssh_approval"]["allow_nets"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    *CENTRAL_EXC.lock().unwrap_or_else(|e| e.into_inner()) = (users, nets);
}

/// Local socket for `pam-check` (root only); every connection: one JSON line in, one out
pub fn serve(data_dir: &str, host_id: &str, send: impl Fn(pb::SshApproval) + Send + Sync + 'static) -> Result<()> {
    let _ = HOST_ID.set(host_id.to_string());
    let path = socket_path(data_dir);
    let _ = std::fs::remove_file(&path);
    let l = UnixListener::bind(&path).with_context(|| path.clone())?;
    let _ = std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600));
    let send = Arc::new(send);
    let dd = data_dir.to_string();
    std::thread::Builder::new().name("ssh-approval".into()).spawn(move || {
        for c in l.incoming().flatten() {
            let (dd, send) = (dd.clone(), send.clone());
            let _ = std::thread::Builder::new().name("ssh-approval-req".into()).spawn(move || {
                let mut line = String::new();
                let mut r = BufReader::new(&c);
                if r.read_line(&mut line).is_err() || line.len() > 4096 {
                    return;
                }
                let q: serde_json::Value = serde_json::from_str(&line).unwrap_or_default();
                let (user, rhost, tty) = (q["user"].as_str().unwrap_or(""), q["rhost"].as_str().unwrap_or(""), q["tty"].as_str().unwrap_or(""));
                let (allow, why) = decide(&dd, user, rhost, tty, &|a| send(a));
                log_line(&dd, &format!("{} user={user} from={rhost} ({why})", if allow { "ALLOW" } else { "DENY" }));
                let _ = (&c).write_all(format!("{}\n", serde_json::json!({ "allow": allow, "why": why })).as_bytes());
            });
        }
    })?;
    Ok(())
}

fn log_line(data_dir: &str, msg: &str) {
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(format!("{}/ssh-approval.log", data_dir.trim_end_matches('/'))) {
        let _ = writeln!(f, "{} {msg}", now_s());
    }
}

/// `tyrosecd pam-check` (called by pam_exec as root): exit 0 = admit, 1 = reject. Never blocks a login if the agent
/// is not running.
pub fn pam_check(data_dir: &str) -> i32 {
    if std::env::var("PAM_TYPE").map(|t| t != "account").unwrap_or(false) {
        return 0;
    }
    let user = std::env::var("PAM_USER").unwrap_or_default();
    let rhost = std::env::var("PAM_RHOST").unwrap_or_default();
    let tty = std::env::var("PAM_TTY").unwrap_or_default();
    // checked here without the agent (test 28.11.2026: with a hanging agent, logins from excepted addresses waited 62 s):
    // approval off, no confirmed phone, local safe-mode switch, local exceptions
    let st = load(data_dir);
    let forced = std::path::Path::new(&tyrosd_core::safemode::flag_path(data_dir)).exists();
    if !st.enabled || st.devices.is_empty() || forced || st.allow_users.iter().any(|u| *u == user) || in_nets(&rhost, &st.allow_nets) {
        return 0;
    }
    let ask = || -> Option<bool> {
        let s = UnixStream::connect(socket_path(data_dir)).ok()?;
        s.set_read_timeout(Some(WAIT + Duration::from_secs(3))).ok()?;
        (&s).write_all(format!("{}\n", serde_json::json!({ "user": user, "rhost": rhost, "tty": tty })).as_bytes()).ok()?;
        let mut line = String::new();
        BufReader::new(&s).read_line(&mut line).ok()?;
        serde_json::from_str::<serde_json::Value>(&line).ok()?["allow"].as_bool()
    };
    match ask() {
        Some(true) => 0,
        Some(false) => 1,
        None => {
            log_line(data_dir, &format!("ALLOW user={user} from={rhost} (agent not reachable – admitted)"));
            0
        }
    }
}

fn pam_exec_present() -> bool {
    ["/lib/x86_64-linux-gnu/security/pam_exec.so", "/lib/aarch64-linux-gnu/security/pam_exec.so", "/usr/lib/x86_64-linux-gnu/security/pam_exec.so",
        "/usr/lib/aarch64-linux-gnu/security/pam_exec.so", "/lib64/security/pam_exec.so", "/usr/lib64/security/pam_exec.so", "/lib/security/pam_exec.so",
        "/usr/lib/security/pam_exec.so"]
        .iter()
        .any(|p| std::path::Path::new(p).exists())
}

fn sshd_uses_pam() -> bool {
    std::process::Command::new("sshd").arg("-T").output().map(|o| String::from_utf8_lossy(&o.stdout).lines().any(|l| l.trim() == "usepam yes")).unwrap_or(false)
}

/// PAM file with our line as the first `account` line (idempotent)
pub fn with_line(pam: &str, line: &str) -> String {
    if pam.contains(MARK) {
        return pam.to_string();
    }
    let mut out = String::new();
    let mut done = false;
    for l in pam.split_inclusive('\n') {
        let t = l.trim_start();
        if !done && (t.starts_with("account") || t.starts_with("@include common-account")) {
            out.push_str(line);
            out.push('\n');
            done = true;
        }
        out.push_str(l);
    }
    if !done {
        out.push_str(line);
        out.push('\n');
    }
    out
}

pub fn without_line(pam: &str) -> String {
    pam.split_inclusive('\n').filter(|l| !l.contains(MARK)).collect()
}

/// `tyrosecd ssh-approval enable|disable|status|allow-user|allow-net|rollback-if-untested`
pub fn cli(data_dir: &str, action: &str, value: Option<&str>) -> Result<()> {
    let mut st = load(data_dir);
    match action {
        "enable" => {
            if !std::path::Path::new(PAM_FILE).exists() {
                bail!("{PAM_FILE} not found – SSH approval needs OpenSSH with PAM");
            }
            if !sshd_uses_pam() {
                bail!("sshd does not use PAM (UsePAM no, or no OpenSSH) – SSH approval is not possible on this server");
            }
            if !pam_exec_present() {
                bail!("pam_exec.so not found – install the PAM modules of the distribution");
            }
            if st.devices.is_empty() {
                bail!("No phone confirmed yet: pair the tyrosec app, then run `sudo tyrosecd devices add <code>`");
            }
            let pam = std::fs::read_to_string(PAM_FILE)?;
            let backup = format!("{}/pam.d-sshd.bak", data_dir.trim_end_matches('/'));
            if !pam.contains(MARK) {
                std::fs::write(&backup, &pam).with_context(|| backup.clone())?;
            }
            let new = with_line(&pam, &pam_line("/opt/tyrosecd/bin/tyrosecd"));
            let tmp = format!("{PAM_FILE}.tyrosec-tmp");
            std::fs::write(&tmp, &new)?;
            std::fs::rename(&tmp, PAM_FILE)?;
            st.enabled = true;
            st.tested = false;
            save(data_dir, &st)?;
            // automatic rollback if no approved login happens within 5 minutes
            let _ = std::process::Command::new("systemd-run")
                .args(["--unit", "tyrosec-ssh-approval-check", "--collect", "--quiet", "--on-active=300", "/opt/tyrosecd/bin/tyrosecd", "ssh-approval", "rollback-if-untested"])
                .output();
            println!("SSH approval enabled. Keep this session open and log in from another terminal now – approve the login on your phone.");
            println!("Without an approved test login within 5 minutes the change is undone automatically. Undo now: sudo tyrosecd ssh-approval disable");
        }
        "disable" | "rollback-if-untested" => {
            if action == "rollback-if-untested" && st.tested {
                return Ok(());
            }
            if let Ok(pam) = std::fs::read_to_string(PAM_FILE) {
                if pam.contains(MARK) {
                    let tmp = format!("{PAM_FILE}.tyrosec-tmp");
                    std::fs::write(&tmp, without_line(&pam))?;
                    std::fs::rename(&tmp, PAM_FILE)?;
                }
            }
            st.enabled = false;
            save(data_dir, &st)?;
            println!("{}", if action == "disable" { "SSH approval disabled." } else { "No approved test login – SSH approval undone." });
        }
        "allow-user" => {
            let v = value.context("user missing")?.to_string();
            if !st.allow_users.contains(&v) {
                st.allow_users.push(v);
            }
            save(data_dir, &st)?;
        }
        "allow-net" => {
            let v = value.context("address or network missing (e.g. 203.0.113.0/24)")?.trim().to_string();
            let (a, bits) = v.split_once('/').map(|(a, b)| (a, Some(b))).unwrap_or((v.as_str(), None));
            if a.parse::<IpAddr>().is_err() || bits.is_some_and(|b| b.parse::<u8>().is_err()) {
                bail!("not an address or network: {v}");
            }
            if !st.allow_nets.contains(&v) {
                st.allow_nets.push(v);
            }
            save(data_dir, &st)?;
        }
        "remove-user" => {
            let v = value.context("user missing")?.to_string();
            st.allow_users.retain(|u| *u != v);
            save(data_dir, &st)?;
        }
        "remove-net" => {
            let v = value.context("address or network missing")?.trim().to_string();
            st.allow_nets.retain(|n| *n != v);
            save(data_dir, &st)?;
        }
        "status" => {}
        other => bail!("unknown: {other} (enable | disable | status | allow-user | remove-user <name> | allow-net | remove-net <address/net>)"),
    }
    let st = load(data_dir);
    println!("SSH approval: {}{}", if st.enabled { "ON" } else { "off" }, if st.enabled && !st.tested { " (not tested yet)" } else { "" });
    println!("Confirmed phones: {}", if st.devices.is_empty() { "none".to_string() } else { st.devices.iter().map(|d| format!("{} ({})", d.name, d.fp)).collect::<Vec<_>>().join(", ") });
    if !st.allow_users.is_empty() || !st.allow_nets.is_empty() {
        println!("Exceptions: users {:?}, networks {:?}", st.allow_users, st.allow_nets);
    }
    Ok(())
}

/// `tyrosecd devices list|add <code>|remove <code>`
pub fn devices(data_dir: &str, action: &str, code: Option<&str>) -> Result<()> {
    let mut st = load(data_dir);
    let offered: Vec<Device> = std::fs::read_to_string(offered_path(data_dir)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    match action {
        "add" => {
            let c = code.context("pairing code missing (shown in the app)")?.trim().to_ascii_uppercase();
            let d = offered.iter().find(|d| d.fp == c).with_context(|| format!("No phone with code {c} known yet – is it paired in the app and has the agent talked to the central server since (≤ 20 s)?"))?;
            if !st.devices.iter().any(|x| x.fp == d.fp) {
                st.devices.push(d.clone());
            }
            save(data_dir, &st)?;
            println!("Phone confirmed: {} ({}) – it may now approve SSH logins on this server", d.name, d.fp);
        }
        "remove" => {
            let c = code.context("code missing")?.trim().to_ascii_uppercase();
            st.devices.retain(|d| d.fp != c);
            save(data_dir, &st)?;
            println!("Phone {c} removed");
        }
        _ => {
            println!("Confirmed: {}", if st.devices.is_empty() { "none".into() } else { st.devices.iter().map(|d| format!("{} {}", d.fp, d.name)).collect::<Vec<_>>().join(", ") });
            let new: Vec<String> = offered.iter().filter(|o| !st.devices.iter().any(|d| d.fp == o.fp)).map(|o| format!("{} {}", o.fp, o.name)).collect();
            if !new.is_empty() {
                println!("Registered in the app, not confirmed here: {}", new.join(", "));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pam_line_placement_and_removal() {
        let deb = "# PAM configuration for the Secure Shell service\n@include common-auth\naccount    required     pam_nologin.so\n@include common-account\nsession [success=ok] pam_selinux.so close\n";
        let n = with_line(deb, &pam_line("/opt/tyrosecd/bin/tyrosecd"));
        let lines: Vec<&str> = n.lines().collect();
        assert!(lines[2].contains("pam_exec.so quiet /opt/tyrosecd/bin/tyrosecd pam-check"), "{n}");
        assert!(lines[3].starts_with("account    required     pam_nologin.so"));
        assert_eq!(with_line(&n, &pam_line("/x")), n, "idempotent");
        assert_eq!(without_line(&n), deb);
        // RHEL style without explicit account line first
        let rh = "#%PAM-1.0\nauth       substack     password-auth\naccount    required     pam_sepermit.so\n";
        assert!(with_line(rh, "L # tyrosec ssh approval").lines().nth(2).unwrap().starts_with("L "));
    }

    #[test]
    fn networks() {
        assert!(in_nets("203.0.113.7", &["203.0.113.0/24".into()]));
        assert!(in_nets("203.0.113.7", &["203.0.113.7".into()]));
        assert!(!in_nets("198.51.100.7", &["203.0.113.0/24".into()]));
        assert!(in_nets("2001:db8::5", &["2001:db8::/32".into()]));
        assert!(!in_nets("not-an-ip", &["0.0.0.0/0".into()]));
    }

    #[test]
    fn decide_without_devices_or_in_safe_mode_admits() {
        let d = std::env::temp_dir().join(format!("tyrosd-ssh-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let dd = d.to_string_lossy().into_owned();
        let sent = Mutex::new(Vec::new());
        assert_eq!(decide(&dd, "root", "203.0.113.7", "ssh", &|a| sent.lock().unwrap().push(a)).0, true, "not enabled");
        save(&dd, &State { enabled: true, devices: vec![Device { fp: "AAAAA-BBBBB".into(), name: "Pixel".into(), key: String::new() }], allow_users: vec!["deploy".into()], allow_nets: vec!["198.51.100.0/24".into()], ..Default::default() }).unwrap();
        assert_eq!(decide(&dd, "deploy", "203.0.113.7", "ssh", &|a| sent.lock().unwrap().push(a)), (true, "exception"));
        assert_eq!(decide(&dd, "root", "198.51.100.9", "ssh", &|a| sent.lock().unwrap().push(a)), (true, "exception"));
        assert!(sent.lock().unwrap().is_empty(), "exceptions never ask the phone");
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn decisions_need_a_confirmed_device_and_a_valid_signature() {
        let d = std::env::temp_dir().join(format!("tyrosd-ssh2-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let dd = d.to_string_lossy().into_owned();
        save(&dd, &State { enabled: true, devices: vec![Device { fp: "AAAAA-BBBBB".into(), name: "Pixel".into(), key: "04".repeat(65) }], ..Default::default() }).unwrap();
        let (tx, rx) = mpsc::channel();
        PENDING.lock().unwrap().get_or_insert_with(HashMap::new).insert("req1".into(), ("root".into(), "203.0.113.7".into(), tx));
        let t = now_s();
        on_replies(&dd, &[pb::ApprovalReply { id: "req1".into(), allow: true, device_fp: "OTHER-DEVCE".into(), signed_at: t, signature: vec![1, 2, 3] }]);
        assert!(rx.try_recv().is_err(), "unknown device ignored");
        on_replies(&dd, &[pb::ApprovalReply { id: "req1".into(), allow: true, device_fp: "AAAAA-BBBBB".into(), signed_at: t, signature: vec![1, 2, 3] }]);
        assert!(rx.try_recv().is_err(), "invalid signature ignored");
        on_replies(&dd, &[pb::ApprovalReply { id: "req1".into(), allow: true, device_fp: "AAAAA-BBBBB".into(), signed_at: t - 3600, signature: vec![] }]);
        assert!(rx.try_recv().is_err(), "stale decision ignored");
        let _ = std::fs::remove_dir_all(d);
    }
}
