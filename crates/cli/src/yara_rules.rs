//! YARA rule pack in the agent: load the stored pack at startup,
//! fetch new packs as announced in the heartbeat response (signed, allowed source only, higher only), swap them
//! without a restart, keep the previous one on errors. Scanning is done by the webshell checker (writes of web
//! code, new files in temp folders).

use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use tyrosd_transport::{rules, update};
use tyrosd_yara::hashlist::HashList;
use tyrosd_yara::{Engine, HashHit, Hit};

use crate::monitor::log;

static ENGINE: RwLock<Option<Arc<Engine>>> = RwLock::new(None);
/// list of known malware hashes of the loaded package (file handle only; lookups read the file, nothing stays in memory)
static HASHES: RwLock<Option<Arc<HashList>>> = RwLock::new(None);
static BUSY: AtomicBool = AtomicBool::new(false);
static WARNED_SOURCE: AtomicBool = AtomicBool::new(false);
/// after an error, retry at most once per hour (Unix seconds of the next attempt)
static RETRY_AT: AtomicU64 = AtomicU64::new(0);

/// files are scanned up to this size at most
pub const MAX_WEB: u64 = 2 << 20;
pub const MAX_OTHER: u64 = 8 << 20;

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn rss_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find(|l| l.starts_with("VmRSS:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

fn set_status(version: &str, count: usize, rss: u64, error: &str) {
    if let Ok(mut s) = rules::STATUS.lock() {
        if !version.is_empty() {
            s.version = version.to_string();
            s.count = count as u32;
            s.rss_kb = rss;
        }
        s.error = error.to_string();
    }
}

pub fn loaded_version() -> Option<String> {
    ENGINE.read().ok()?.as_ref().map(|e| e.version.clone())
}

/// load the stored pack (error → previous pack); runs in its own thread, the agent starts immediately
fn load(data_dir: &str) {
    let mut tries = 0;
    while let Some(v) = rules::current(data_dir) {
        tries += 1;
        let before = rss_kb();
        match Engine::load(&rules::dir(data_dir, &v), &v) {
            Ok(e) => {
                let delta = rss_kb().saturating_sub(before);
                log(format!("YARA rules {v}: {} rules loaded ({} ms, +{} MB)", e.count, e.compile_ms, delta / 1024));
                set_status(&v, e.count, delta, "");
                *ENGINE.write().unwrap() = Some(Arc::new(e));
                load_hashes(&rules::dir(data_dir, &v), &v);
                return;
            }
            Err(e) => {
                log(format!("YARA rules {v} failed to load: {e:#}"));
                set_status("", 0, 0, &format!("{v}: {e:#}"));
                if tries > 3 || rules::fall_back(data_dir, &v).is_none() {
                    return;
                }
            }
        }
    }
}

/// Open the optional hash list of the package (`hashes.bin`); an older package without it, or a damaged file, simply
/// means no hash check (the rules keep working).
fn load_hashes(dir: &std::path::Path, version: &str) {
    let p = dir.join("hashes.bin");
    let list = if p.is_file() {
        match HashList::open(&p) {
            Ok(l) => {
                log(format!("Malware hash list {version}: {} entries", l.count));
                Some(Arc::new(l))
            }
            Err(e) => {
                log(format!("Malware hash list {version} ignored: {e}"));
                None
            }
        }
    } else {
        None
    };
    if let Ok(mut g) = HASHES.write() {
        *g = list;
    }
}

pub fn start(data_dir: String) {
    let _ = std::thread::Builder::new().name("yara-load".into()).spawn(move || load(&data_dir));
}

/// Heartbeat response: newer pack offered → fetch and load
pub fn on_ack(version: &str, base: &str, sources: &[String], data_dir: &str) {
    let Some(want) = rules::number(version) else { return };
    let have = loaded_version().or_else(|| rules::current(data_dir));
    if have.as_deref().and_then(rules::number).is_some_and(|h| h >= want) || now() < RETRY_AT.load(Ordering::Relaxed) {
        return;
    }
    if !update::source_allowed(base, sources) {
        if !WARNED_SOURCE.swap(true, Ordering::SeqCst) {
            log(format!("Rule source {base} not allowed (update_sources) – ignored"));
        }
        return;
    }
    if BUSY.swap(true, Ordering::SeqCst) {
        return;
    }
    let (base, dd) = (base.to_string(), data_dir.to_string());
    let _ = std::thread::Builder::new().name("yara-update".into()).spawn(move || {
        match rules::fetch_newer(&base, &dd, have.as_deref()) {
            Ok(Some(v)) => {
                log(format!("YARA rule pack {v} fetched"));
                load(&dd);
            }
            Ok(None) => {}
            Err(e) => {
                log(format!("YARA rule pack rejected: {e:#}"));
                set_status("", 0, 0, &format!("{e:#}"));
                RETRY_AT.store(now() + 3600, Ordering::Relaxed);
            }
        }
        BUSY.store(false, Ordering::SeqCst);
    });
}

/// Result of checking one file: YARA matches and/or a match in the hash list
#[derive(Default)]
pub struct FileScan {
    pub hits: Vec<Hit>,
    pub hash: Option<HashHit>,
}

/// Scan a file (reads at most `limit` bytes; larger files are not scanned) and check the SHA-256 of the data that was
/// read anyway against the hash list
pub fn scan_path_ex(path: &str, limit: u64) -> FileScan {
    let engine = ENGINE.read().ok().and_then(|g| g.clone());
    let hashes = HASHES.read().ok().and_then(|g| g.clone());
    if engine.is_none() && hashes.is_none() {
        return FileScan::default();
    }
    // do not follow symlinks (a website user could replace the file between event and scan with a link to
    // a root file), non-blocking (FIFO); regular files only (below)
    use std::os::unix::fs::OpenOptionsExt;
    let Ok(f) = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path) else {
        return FileScan::default();
    };
    let Ok(meta) = f.metadata() else { return FileScan::default() };
    if !meta.is_file() || meta.len() == 0 || meta.len() > limit {
        return FileScan::default();
    }
    let mut data = Vec::with_capacity(meta.len() as usize);
    if f.take(limit).read_to_end(&mut data).is_err() {
        return FileScan::default();
    }
    FileScan {
        hash: hashes.as_ref().and_then(|h| tyrosd_yara::check_hash(h, &data)),
        hits: engine.map(|e| e.scan(&data)).unwrap_or_default(),
    }
}

/// new/changed file in a temp folder (drop location for downloaded malware)
pub fn tmp_file(path: &str) -> bool {
    let l = tyrosd_core::container::effective(path);
    (l.starts_with("/tmp/") || l.starts_with("/var/tmp/") || l.starts_with("/dev/shm/")) && !l.contains("/systemd-private-")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tyrosd_yara::hashlist::{encode, Entry};

    /// One sequential test (the lists are process-wide statics): missing / damaged list = no error and no match, a valid list
    /// reports a harmless test file whose hash was entered into a test list, a newer package replaces it.
    #[test]
    fn hash_list_load_and_match() {
        use sha2::Digest;
        let d = std::env::temp_dir().join(format!("tyrosd-yr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let content = b"<?php // harmless test file, only its hash is on the test list
";
        let f = d.join("sample.php");
        std::fs::write(&f, content).unwrap();
        let path = f.to_str().unwrap();
        let digest: [u8; 32] = sha2::Sha256::digest(content).into();
        // no list (older package) and no engine: nothing happens, no error
        load_hashes(&d, "r1");
        assert!(scan_path_ex(path, MAX_WEB).hash.is_none());
        // damaged list: ignored
        std::fs::write(d.join("hashes.bin"), b"TYHL garbage").unwrap();
        load_hashes(&d, "r2");
        assert!(HASHES.read().unwrap().is_none());
        assert!(scan_path_ex(path, MAX_WEB).hash.is_none());
        // valid list: the file is reported with source and family, never its content
        let e = Entry { sha256: digest, source: 0, kind: 2, family: "TestFamily".into() };
        std::fs::write(d.join("hashes.bin"), encode(&["TestList".into()], &[e]).unwrap()).unwrap();
        load_hashes(&d, "r3");
        let h = scan_path_ex(path, MAX_WEB).hash.expect("hash match");
        assert_eq!((h.source.as_str(), h.family.as_str(), h.kind), ("TestList", "TestFamily", "php"));
        let detail = tyrosd_yara::hash_detail(path, &h);
        assert!(detail.contains(&h.sha256) && !detail.contains("harmless"));
        // other files and files above the limit do not match
        std::fs::write(d.join("other.php"), b"<?php echo 1;").unwrap();
        assert!(scan_path_ex(d.join("other.php").to_str().unwrap(), MAX_WEB).hash.is_none());
        assert!(scan_path_ex(path, 10).hash.is_none());
        // a package without the list switches it off again
        std::fs::remove_file(d.join("hashes.bin")).unwrap();
        load_hashes(&d, "r4");
        assert!(scan_path_ex(path, MAX_WEB).hash.is_none());
        let _ = std::fs::remove_dir_all(&d);
    }
}
