//! Deploy window (main plan 7.2): CI/deploy scripts announce a deploy via
//! `tyrosd deploy start|end`. The running agent reads the
//! marker (file, writable by root only) and tags events within the window with
//! `deploy:<label>`. The central server groups them instead of alerting on each one.

use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DeployMarker {
    pub label: String,
    /// Unix seconds; after that the window counts as ended (protects against a forgotten `end`)
    pub until: u64,
    /// Optional: only paths under these prefixes (e.g. webroot)
    #[serde(default)]
    pub paths: Vec<String>,
    /// Who opened the window (0.9.19: account and, from an SSH session, the client address); only for report texts.
    /// Older markers have none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub by: String,
}

pub struct DeployWindow {
    path: String,
    cache: Mutex<(Instant, Option<DeployMarker>)>,
}

fn now_s() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl DeployWindow {
    pub fn new(path: impl Into<String>) -> DeployWindow {
        let path: String = path.into();
        let _ = MARKER_PATH.set(path.clone());
        DeployWindow { path, cache: Mutex::new((Instant::now() - Duration::from_secs(10), None)) }
    }

    /// Label if `p` lies within an active deploy window (marker read at most once per second).
    pub fn label_for(&self, p: &str) -> Option<String> {
        let mut c = self.cache.lock().unwrap();
        if c.0.elapsed() > Duration::from_secs(1) {
            c.1 = std::fs::read(&self.path).ok().and_then(|d| serde_json::from_slice::<DeployMarker>(&d).ok());
            c.0 = Instant::now();
        }
        let m = c.1.as_ref()?;
        if m.until < now_s() {
            return None;
        }
        if !m.paths.is_empty() && !m.paths.iter().any(|x| p.starts_with(x.as_str())) {
            return None;
        }
        Some(m.label.clone())
    }

    pub fn start(path: &str, label: &str, minutes: u64, paths: Vec<String>) -> anyhow::Result<()> {
        let m = DeployMarker { label: label.to_string(), until: now_s() + minutes * 60, paths, by: caller_now() };
        if let Some(d) = std::path::Path::new(path).parent() {
            std::fs::create_dir_all(d)?;
        }
        let tmp = format!("{path}.tmp");
        std::fs::write(&tmp, serde_json::to_vec(&m)?)?;
        std::fs::rename(tmp, path)?;
        Ok(())
    }

    pub fn end(path: &str) -> anyhow::Result<()> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

/// Name of the account with this uid from `/etc/passwd` text (`uid N` if unknown)
pub fn user_of(passwd: &str, uid: u32) -> String {
    passwd
        .lines()
        .find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.get(2).and_then(|x| x.parse::<u32>().ok()) == Some(uid)).then(|| f[0].to_string())
        })
        .unwrap_or_else(|| format!("uid {uid}"))
}

/// Who opened the window: `root via SSH from 203.0.113.9` / `root` / `uid 1000` - from the process that runs `tyrosecd deploy
/// start` (its real user and the SSH client address from `SSH_CONNECTION`/`SSH_CLIENT`, if the call comes from an SSH session).
/// Only a text for the report; it decides nothing.
pub fn caller_description(passwd: &str, uid: u32, ssh_env: Option<&str>) -> String {
    let who = user_of(passwd, uid);
    match ssh_env.and_then(|v| v.split_whitespace().next()).filter(|ip| ip.parse::<std::net::IpAddr>().is_ok()) {
        Some(ip) => format!("{who} via SSH from {ip}"),
        None => who,
    }
}

fn caller_now() -> String {
    let ssh = std::env::var("SSH_CONNECTION").or_else(|_| std::env::var("SSH_CLIENT")).ok();
    // SAFETY: getuid has no failure case and no arguments
    let uid = unsafe { libc::getuid() };
    caller_description(&std::fs::read_to_string("/etc/passwd").unwrap_or_default(), uid, ssh.as_deref())
}

static MARKER_PATH: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Who opened the currently valid deploy window of this agent (`None`: no window or an older marker without the entry).
/// For the text of detections that are reported during a window: a window opened by an unexpected account or from an
/// unexpected address is visible there. Reads the marker file (at most 4 KB).
pub fn opened_by() -> Option<String> {
    let path = MARKER_PATH.get()?;
    let data = std::fs::read(path).ok().filter(|d| d.len() < 4096)?;
    let m: DeployMarker = serde_json::from_slice(&data).ok()?;
    // printable ASCII, 80 characters: the file is written by root only, but it ends up in a report text
    let by: String = m.by.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').take(80).collect();
    (m.until >= now_s() && !by.is_empty()).then_some(by)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caller_is_described() {
        let pw = "root:x:0:0::/root:/bin/bash\ndeploy:x:1001:1001::/home/deploy:/bin/bash\n"; // guard:ok test data (passwd without secrets)
        assert_eq!(caller_description(pw, 0, None), "root");
        assert_eq!(caller_description(pw, 1001, Some("203.0.113.9 51234 192.0.2.1 22")), "deploy via SSH from 203.0.113.9");
        assert_eq!(caller_description(pw, 4242, Some("2001:db8::1 51234 2001:db8::2 22")), "uid 4242 via SSH from 2001:db8::1");
        // no address-like value (forged or broken environment): only the account, never raw text of the variable
        assert_eq!(caller_description(pw, 0, Some("evil\nline injected")), "root");
        assert_eq!(caller_description(pw, 0, Some("")), "root");
    }

    /// the marker carries who opened it; markers of older agents (no `by`) still load
    #[test]
    fn marker_with_and_without_caller() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("deploy.json").to_string_lossy().into_owned();
        DeployWindow::start(&p, "release-42", 5, vec![]).unwrap();
        let m: DeployMarker = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        assert_eq!(m.label, "release-42");
        assert!(!m.by.is_empty(), "{m:?}");
        let old = br#"{"label":"x","until":99999999999,"paths":[]}"#;
        let m: DeployMarker = serde_json::from_slice(old).unwrap();
        assert!(m.by.is_empty());
        let w = DeployWindow::new(p.clone());
        assert_eq!(w.label_for("/var/www/x").as_deref(), Some("release-42"));
    }
}
