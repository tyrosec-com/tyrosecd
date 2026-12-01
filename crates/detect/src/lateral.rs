//! L7 (plan 2026-12-01): lateral movement – outgoing SSH and database/cache connections to other hosts from a
//! process that is not part of an admin's SSH session (web server chain, cron, unknown programs). Wanted targets
//! (backups via SSH, the application's remote database) are learned silently during the first 7 days per program and
//! target; afterwards a new pair is reported once. Read only.

use std::collections::BTreeSet;

/// SSH and typical database/cache ports of other servers
pub const PORTS: &[u16] = &[22, 3306, 5432, 6379, 27017, 9200, 11211, 5984];
pub const LEARN_S: i64 = 7 * 86400;
const MAX_SEEN: usize = 5000;
pub const STATE: &str = "/var/lib/tyrosecd/lateral.txt";

pub struct Profile {
    path: String,
    since: i64,
    seen: BTreeSet<String>,
}

impl Profile {
    /// State file: first line = start of the learning phase (unix seconds), then one learned pair per line
    pub fn load(path: &str, now: i64) -> Profile {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        let mut lines = text.lines();
        let since = lines.next().and_then(|l| l.trim().parse().ok());
        let seen = lines.filter(|l| !l.is_empty()).map(String::from).collect();
        let p = Profile { path: path.to_string(), since: since.unwrap_or(now), seen };
        if since.is_none() {
            p.save();
        }
        p
    }

    fn save(&self) {
        let mut out = format!("{}\n", self.since);
        for k in &self.seen {
            out.push_str(k);
            out.push('\n');
        }
        let _ = std::fs::write(&self.path, out);
    }

    /// Record a program+target pair; true = report it (new after the learning phase)
    pub fn note(&mut self, key: &str, now: i64) -> bool {
        if self.seen.contains(key) {
            return false;
        }
        if self.seen.len() < MAX_SEEN {
            self.seen.insert(key.to_string());
            self.save();
        }
        now - self.since >= LEARN_S
    }
}

/// Shared profile of the agent (state file in the data directory; learning starts with the first run)
pub fn note_global(key: &str) -> bool {
    static P: std::sync::OnceLock<std::sync::Mutex<Profile>> = std::sync::OnceLock::new();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    P.get_or_init(|| std::sync::Mutex::new(Profile::load(STATE, now))).lock().unwrap_or_else(|e| e.into_inner()).note(key, now)
}

/// Is an admin's interactive SSH session part of the chain? (The admin's own `ssh other-server` is not lateral movement.)
pub fn admin_session(chain: &[String]) -> bool {
    chain.iter().skip(1).any(|c| c == "sshd" || c.starts_with("sshd-session") || c == "sshd-auth")
}

/// Port of interest for an outgoing connection
pub fn watched(port: u16) -> bool {
    PORTS.contains(&port)
}

pub fn service(port: u16) -> &'static str {
    match port {
        22 => "SSH",
        3306 => "MySQL/MariaDB",
        5432 => "PostgreSQL",
        6379 => "Redis",
        27017 => "MongoDB",
        9200 => "Elasticsearch",
        11211 => "Memcached",
        5984 => "CouchDB",
        _ => "?",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn learns_then_reports_new_pairs_once() {
        let dir = std::env::temp_dir().join(format!("tyrosd-lat-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("l.txt").to_string_lossy().into_owned();
        let t0 = 1_800_000_000;
        let mut p = Profile::load(&f, t0);
        assert!(!p.note("/usr/bin/rsync|192.0.2.10:22", t0 + 60), "learning phase");
        let later = t0 + LEARN_S + 1;
        let mut p = Profile::load(&f, later);
        assert!(!p.note("/usr/bin/rsync|192.0.2.10:22", later), "learned");
        assert!(p.note("/usr/bin/php8.2|198.51.100.7:3306", later), "new pair");
        assert!(!p.note("/usr/bin/php8.2|198.51.100.7:3306", later), "only once");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn admin_sessions_and_ports() {
        let c = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(admin_session(&c(&["ssh", "bash", "sshd"])));
        assert!(!admin_session(&c(&["ssh", "sh", "cron"])));
        assert!(!admin_session(&c(&["sshd"])), "the process itself does not count");
        assert!(watched(22) && watched(5432) && !watched(443));
    }
}
