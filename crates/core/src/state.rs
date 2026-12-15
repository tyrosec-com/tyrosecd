//! Persistent agent state (replaces in-RAM hash tables):
//! - `state`: path → hash (binary), hash of the stored version, metadata
//! - `blobs`: hash → zstd-compressed content (diff base), replaces the
//!   many individual files of the old snapshot cache
//! - `meta`: counters and flags
//! - `history`: path → most recently seen raw hashes (SHA-256) – basis for "restore only to
//!   a version the agent has seen itself" (security review K1)
//! - `actions`: action ID → timestamp, status, message – every action from the central server runs at most once
//!   (also across restarts), IDs are kept for `ACTIONS_KEEP`
//!
//! Embedded (redb, pure Rust, a single file, no service). Only the redb page cache (bounded)
//! and a buffer of not yet written changes live in RAM; the buffer is
//! written in batches.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use redb::{Database, Durability, ReadableTable, ReadableTableMetadata, TableDefinition};

use crate::event::FileMeta;

const STATE: TableDefinition<&str, &[u8]> = TableDefinition::new("state");
const BLOBS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("blobs");
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
const HISTORY: TableDefinition<&str, &[u8]> = TableDefinition::new("history");

const ACTIONS: TableDefinition<u64, &[u8]> = TableDefinition::new("actions");

/// Number of most recently seen versions the agent remembers per path.
pub const HISTORY_MAX: usize = 16;
/// how long executed action IDs stay stored
pub const ACTIONS_KEEP: Duration = Duration::from_secs(30 * 24 * 3600);

/// Status of an action from the central server
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionRun {
    /// started, result not (yet) stored – currently running or interrupted by a restart
    Running { ts_ns: i64 },
    Done { ts_ns: i64, ok: bool, message: String },
}

impl ActionRun {
    fn encode(&self) -> Vec<u8> {
        let (ts, st, msg) = match self {
            ActionRun::Running { ts_ns } => (*ts_ns, 0u8, ""),
            ActionRun::Done { ts_ns, ok, message } => (*ts_ns, if *ok { 1 } else { 2 }, message.as_str()),
        };
        let mut v = ts.to_le_bytes().to_vec();
        v.push(st);
        // truncate the message (at a character boundary)
        let mut end = msg.len().min(500);
        while !msg.is_char_boundary(end) {
            end -= 1;
        }
        v.extend_from_slice(&msg.as_bytes()[..end]);
        v
    }

    fn decode(b: &[u8]) -> Option<ActionRun> {
        let ts_ns = i64::from_le_bytes(b.get(..8)?.try_into().ok()?);
        Some(match b.get(8)? {
            0 => ActionRun::Running { ts_ns },
            s => ActionRun::Done { ts_ns, ok: *s == 1, message: String::from_utf8_lossy(&b[9..]).into_owned() },
        })
    }
}

/// State of a file.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    /// hash of the raw content (for symlinks: hash of the target)
    pub hash: [u8; 32],
    /// hash of the stored (possibly masked) version = diff base
    pub stored: Option<[u8; 32]>,
    pub meta: FileMeta,
}

impl Entry {
    fn encode(&self) -> Vec<u8> {
        let caps = self.meta.caps.as_deref().and_then(|c| hex::decode(c).ok()).unwrap_or_default();
        let mut v = Vec::with_capacity(1 + 32 + 32 + 48 + 1 + caps.len());
        let flags = (self.stored.is_some() as u8) | ((!caps.is_empty() as u8) << 1);
        v.push(flags);
        v.extend_from_slice(&self.hash);
        if let Some(s) = &self.stored {
            v.extend_from_slice(s);
        }
        let m = &self.meta;
        v.extend_from_slice(&m.size.to_le_bytes());
        v.extend_from_slice(&m.mode.to_le_bytes());
        v.extend_from_slice(&m.uid.to_le_bytes());
        v.extend_from_slice(&m.gid.to_le_bytes());
        v.extend_from_slice(&m.ino.to_le_bytes());
        v.extend_from_slice(&m.mtime_ns.to_le_bytes());
        v.extend_from_slice(&m.ctime_ns.to_le_bytes());
        if !caps.is_empty() {
            v.push(caps.len().min(255) as u8);
            v.extend_from_slice(&caps[..caps.len().min(255)]);
        }
        v
    }

    fn decode(b: &[u8]) -> Option<Entry> {
        let flags = *b.first()?;
        let mut i = 1;
        let take = |i: &mut usize, n: usize| -> Option<&[u8]> {
            let s = b.get(*i..*i + n)?;
            *i += n;
            Some(s)
        };
        let hash: [u8; 32] = take(&mut i, 32)?.try_into().ok()?;
        let stored = if flags & 1 != 0 { Some(take(&mut i, 32)?.try_into().ok()?) } else { None };
        let u64_ = |s: &[u8]| u64::from_le_bytes(s.try_into().unwrap());
        let u32_ = |s: &[u8]| u32::from_le_bytes(s.try_into().unwrap());
        let size = u64_(take(&mut i, 8)?);
        let mode = u32_(take(&mut i, 4)?);
        let uid = u32_(take(&mut i, 4)?);
        let gid = u32_(take(&mut i, 4)?);
        let ino = u64_(take(&mut i, 8)?);
        let mtime_ns = u64_(take(&mut i, 8)?) as i64;
        let ctime_ns = u64_(take(&mut i, 8)?) as i64;
        let caps = if flags & 2 != 0 {
            let n = *take(&mut i, 1)?.first()? as usize;
            Some(hex::encode(take(&mut i, n)?))
        } else {
            None
        };
        Some(Entry { hash, stored, meta: FileMeta { size, mode, uid, gid, ino, mtime_ns, ctime_ns, caps } })
    }
}

/// Hex hash (from `hash::hash_bytes`) → 32 bytes.
pub fn hash_from_hex(h: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    if let Ok(v) = hex::decode(h) {
        let n = v.len().min(32);
        out[..n].copy_from_slice(&v[..n]);
    }
    out
}

#[derive(Default)]
struct Pending {
    /// None = deleted
    state: HashMap<String, Option<Entry>>,
    blobs: HashMap<[u8; 32], Vec<u8>>,
    /// newly seen raw hashes per path (oldest first)
    hist: HashMap<String, Vec<[u8; 32]>>,
    bytes: usize,
}

pub struct State {
    db: Database,
    /// the diff bases could not be dropped after a change of the redaction rules: hide them in memory instead
    stale_bases: bool,
    pending: Mutex<Pending>,
    blob_bytes: AtomicU64,
    blob_budget: u64,
    last_durable: Mutex<Instant>,
    path: String,
}

/// The buffer is written once it grows beyond these limits (entries or bytes).
const FLUSH_ENTRIES: usize = 20_000;
const FLUSH_BYTES: usize = 16 * 1024 * 1024;

impl State {
    pub fn open(path: &str, cache_mb: usize, blob_budget: u64) -> Result<Arc<State>> {
        if let Some(d) = std::path::Path::new(path).parent() {
            std::fs::create_dir_all(d)?;
        }
        let db = Database::builder().set_cache_size(cache_mb * 1024 * 1024).create(path)?;
        let txn = db.begin_write()?;
        {
            txn.open_table(STATE)?;
            txn.open_table(BLOBS)?;
            txn.open_table(META)?;
            txn.open_table(HISTORY)?;
            txn.open_table(ACTIONS)?;
        }
        txn.commit()?;
        // Redaction rules changed (A1): the stored diff bases were masked with the old rules and may hold a plaintext secret.
        // Drop them, so the next change goes out as a full, freshly masked content (`no_base`) instead of a diff against them.
        let stale_bases = match Self::drop_old_bases(&db) {
            Ok(()) => false,
            Err(_) => true,
        };
        let blob_bytes = {
            let r = db.begin_read()?;
            let m = r.open_table(META)?;
            let v = m.get("blob_bytes")?.map(|g| g.value()).unwrap_or(0);
            v
        };
        let s = Arc::new(State {
            db,
            pending: Mutex::new(Pending::default()),
            blob_bytes: AtomicU64::new(blob_bytes),
            stale_bases,
            blob_budget,
            last_durable: Mutex::new(Instant::now()),
            path: path.to_string(),
        });
        // background: write the buffer every second, durably (fsync) every 30 s
        let w = Arc::downgrade(&s);
        std::thread::Builder::new()
            .name("state-flush".into())
            .spawn(move || loop {
                std::thread::sleep(Duration::from_secs(1));
                let Some(s) = w.upgrade() else { break };
                let durable = s.last_durable.lock().unwrap().elapsed() >= Duration::from_secs(30);
                let _ = s.flush(durable);
            })?;
        Ok(s)
    }

    /// Version of the redaction rules (`redact::REDACT_VERSION`) the stored diff bases were made with. On a mismatch
    /// (update, or a state of an older agent without the entry) all bases are dropped: `Entry.stored = None` and the
    /// blob table is emptied. Fresh state: only the version is written.
    fn drop_old_bases(db: &Database) -> Result<()> {
        let cur = crate::redact::REDACT_VERSION;
        let have = {
            let r = db.begin_read()?;
            let m = r.open_table(META)?;
            let v = m.get("redact_version")?.map(|g| g.value()).unwrap_or(0);
            v
        };
        if have == cur {
            return Ok(());
        }
        let mut txn = db.begin_write()?;
        txn.set_durability(Durability::Immediate);
        {
            let mut rewrite: Vec<(String, Vec<u8>)> = Vec::new();
            {
                let t = txn.open_table(STATE)?;
                for kv in t.iter()? {
                    let (k, v) = kv?;
                    if v.value().first().is_some_and(|f| f & 1 != 0) {
                        if let Some(mut e) = Entry::decode(v.value()) {
                            e.stored = None;
                            rewrite.push((k.value().to_string(), e.encode()));
                        }
                    }
                }
            }
            let mut t = txn.open_table(STATE)?;
            for (k, v) in &rewrite {
                t.insert(k.as_str(), v.as_slice())?;
            }
        }
        txn.delete_table(BLOBS)?;
        txn.open_table(BLOBS)?;
        {
            let mut m = txn.open_table(META)?;
            m.insert("blob_bytes", 0)?;
            m.insert("redact_version", cur)?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn get(&self, path: &str) -> Option<Entry> {
        let mut e = self.get_raw(path)?;
        if self.stale_bases {
            e.stored = None;
        }
        Some(e)
    }

    fn get_raw(&self, path: &str) -> Option<Entry> {
        if let Some(e) = self.pending.lock().unwrap().state.get(path) {
            return e.clone();
        }
        let r = self.db.begin_read().ok()?;
        let t = r.open_table(STATE).ok()?;
        let g = t.get(path).ok()??;
        Entry::decode(g.value())
    }

    pub fn put(&self, path: &str, e: Entry) {
        let full = {
            let mut p = self.pending.lock().unwrap();
            p.bytes += path.len() + 120;
            p.state.insert(path.to_string(), Some(e));
            p.state.len() >= FLUSH_ENTRIES || p.bytes >= FLUSH_BYTES
        };
        if full {
            let _ = self.flush(false);
        }
    }

    pub fn remove(&self, path: &str) {
        let full = {
            let mut p = self.pending.lock().unwrap();
            p.bytes += path.len() + 16;
            p.state.insert(path.to_string(), None);
            p.state.len() >= FLUSH_ENTRIES
        };
        if full {
            let _ = self.flush(false);
        }
    }

    /// Remember the raw hash (SHA-256) of a version the agent has read itself.
    pub fn remember(&self, path: &str, h: &[u8; 32]) {
        let full = {
            let mut p = self.pending.lock().unwrap();
            let v = p.hist.entry(path.to_string()).or_default();
            if v.last() == Some(h) {
                return;
            }
            v.retain(|x| x != h);
            v.push(*h);
            if v.len() > HISTORY_MAX {
                v.remove(0);
            }
            p.bytes += path.len() + 32;
            p.bytes >= FLUSH_BYTES
        };
        if full {
            let _ = self.flush(false);
        }
    }

    /// Has the agent ever seen a version with this raw hash for exactly this path?
    pub fn seen_hash(&self, path: &str, h: &[u8; 32]) -> bool {
        if self.pending.lock().unwrap().hist.get(path).is_some_and(|v| v.contains(h)) {
            return true;
        }
        let Ok(r) = self.db.begin_read() else { return false };
        let Ok(t) = r.open_table(HISTORY) else { return false };
        let Ok(Some(g)) = t.get(path) else { return false };
        let found = g.value().chunks_exact(32).any(|c| c == h.as_slice());
        found
    }

    /// Test helper: pretend the stored bases were made with the rule version `v` (takes effect on the next `open`).
    #[cfg(test)]
    pub fn test_set_rules_version(&self, v: u64) {
        let txn = self.db.begin_write().unwrap();
        txn.open_table(META).unwrap().insert("redact_version", v).unwrap();
        txn.commit().unwrap();
    }

    pub fn blob_exists(&self, h: &[u8; 32]) -> bool {
        if self.pending.lock().unwrap().blobs.contains_key(h) {
            return true;
        }
        self.db
            .begin_read()
            .ok()
            .and_then(|r| r.open_table(BLOBS).ok())
            .and_then(|t| t.get(h.as_slice()).ok().flatten().map(|_| ()))
            .is_some()
    }

    /// Store content (zstd). `false` if the budget is exhausted.
    pub fn blob_put(&self, h: &[u8; 32], data: &[u8]) -> bool {
        if self.blob_exists(h) {
            return true;
        }
        let Ok(comp) = zstd::encode_all(data, 3) else { return false };
        if self.blob_bytes.load(Ordering::Relaxed) + comp.len() as u64 > self.blob_budget {
            return false;
        }
        self.blob_bytes.fetch_add(comp.len() as u64, Ordering::Relaxed);
        let full = {
            let mut p = self.pending.lock().unwrap();
            p.bytes += comp.len();
            p.blobs.insert(*h, comp);
            p.bytes >= FLUSH_BYTES
        };
        if full {
            let _ = self.flush(false);
        }
        true
    }

    pub fn blob_get(&self, h: &[u8; 32]) -> Option<Vec<u8>> {
        let comp = {
            let p = self.pending.lock().unwrap();
            p.blobs.get(h).cloned()
        };
        let comp = match comp {
            Some(c) => c,
            None => {
                let r = self.db.begin_read().ok()?;
                let t = r.open_table(BLOBS).ok()?;
                let g = t.get(h.as_slice()).ok()??;
                g.value().to_vec()
            }
        };
        zstd::decode_all(&comp[..]).ok()
    }

    /// Write the buffer. `durable` = with fsync.
    pub fn flush(&self, durable: bool) -> Result<()> {
        let mut p = self.pending.lock().unwrap();
        if p.state.is_empty() && p.blobs.is_empty() && p.hist.is_empty() && !durable {
            return Ok(());
        }
        let mut txn = self.db.begin_write()?;
        txn.set_durability(if durable { Durability::Immediate } else { Durability::None });
        {
            let mut t = txn.open_table(STATE)?;
            for (k, v) in p.state.iter() {
                match v {
                    Some(e) => {
                        t.insert(k.as_str(), e.encode().as_slice())?;
                    }
                    None => {
                        t.remove(k.as_str())?;
                    }
                }
            }
            let mut b = txn.open_table(BLOBS)?;
            for (k, v) in p.blobs.iter() {
                b.insert(k.as_slice(), v.as_slice())?;
            }
            let mut hst = txn.open_table(HISTORY)?;
            for (k, new) in p.hist.iter() {
                let mut v: Vec<[u8; 32]> = match hst.get(k.as_str())? {
                    Some(g) => g.value().chunks_exact(32).map(|c| c.try_into().unwrap()).collect(),
                    None => Vec::new(),
                };
                for h in new {
                    v.retain(|x| x != h);
                    v.push(*h);
                }
                let skip = v.len().saturating_sub(HISTORY_MAX);
                let flat: Vec<u8> = v[skip..].iter().flatten().copied().collect();
                hst.insert(k.as_str(), flat.as_slice())?;
            }
            let mut m = txn.open_table(META)?;
            m.insert("blob_bytes", self.blob_bytes.load(Ordering::Relaxed))?;
        }
        txn.commit()?;
        // release the buffer (including capacity, so RSS goes down again)
        *p = Pending::default();
        if durable {
            *self.last_durable.lock().unwrap() = Instant::now();
        }
        Ok(())
    }

    /// Begin an action: atomically "never seen → mark as running" (durably, before execution).
    /// `None` = may run now; otherwise the previous status (do not run again). Also cleans up IDs older
    /// than `ACTIONS_KEEP`.
    pub fn action_begin(&self, id: u64, now_ns: i64) -> Result<Option<ActionRun>> {
        let mut txn = self.db.begin_write()?;
        txn.set_durability(Durability::Immediate);
        let prev = {
            let mut t = txn.open_table(ACTIONS)?;
            let prev = t.get(id)?.map(|g| ActionRun::decode(g.value()).unwrap_or(ActionRun::Running { ts_ns: 0 }));
            let cutoff = now_ns - ACTIONS_KEEP.as_nanos() as i64;
            let old: Vec<u64> = t
                .iter()?
                .filter_map(|r| r.ok())
                .filter(|(_, v)| v.value().get(..8).and_then(|b| b.try_into().ok()).map(i64::from_le_bytes).is_some_and(|ts| ts < cutoff))
                .map(|(k, _)| k.value())
                .collect();
            for k in old {
                if k != id {
                    t.remove(k)?;
                }
            }
            if prev.is_none() {
                t.insert(id, ActionRun::Running { ts_ns: now_ns }.encode().as_slice())?;
            }
            prev
        };
        txn.commit()?;
        Ok(prev)
    }

    /// Store the result of an action (to report it again on a repeat).
    pub fn action_finish(&self, id: u64, now_ns: i64, ok: bool, message: &str) -> Result<()> {
        let mut txn = self.db.begin_write()?;
        txn.set_durability(Durability::Immediate);
        txn.open_table(ACTIONS)?.insert(id, ActionRun::Done { ts_ns: now_ns, ok, message: message.to_string() }.encode().as_slice())?;
        txn.commit()?;
        Ok(())
    }

    pub fn is_complete(&self) -> bool {
        self.meta_get("complete") == 1
    }

    pub fn set_complete(&self, v: bool) -> Result<()> {
        self.flush(false)?;
        let mut txn = self.db.begin_write()?;
        txn.set_durability(Durability::Immediate);
        txn.open_table(META)?.insert("complete", v as u64)?;
        txn.commit()?;
        Ok(())
    }

    fn meta_get(&self, k: &str) -> u64 {
        self.db
            .begin_read()
            .ok()
            .and_then(|r| r.open_table(META).ok())
            .and_then(|t| t.get(k).ok().flatten().map(|g| g.value()))
            .unwrap_or(0)
    }

    /// Number of known paths (excluding the unwritten buffer).
    pub fn count(&self) -> u64 {
        self.db
            .begin_read()
            .ok()
            .and_then(|r| r.open_table(STATE).ok())
            .and_then(|t| t.len().ok())
            .unwrap_or(0)
    }

    /// Known paths below `root` whose file no longer exists.
    /// Walks the sorted table without loading all paths into RAM.
    pub fn missing_under(&self, root: &str) -> Result<Vec<String>> {
        self.missing_under_paced(root, || true)
    }

    /// Like `missing_under`; `tick` is called per known path and may pause (paced scans, 0.9.15) or end the search
    /// early by returning false (the paths found so far are returned).
    pub fn missing_under_paced(&self, root: &str, mut tick: impl FnMut() -> bool) -> Result<Vec<String>> {
        self.flush(false)?;
        let prefix = if root == "/" { "/".to_string() } else { format!("{}/", root.trim_end_matches('/')) };
        let mut out = Vec::new();
        let r = self.db.begin_read()?;
        let t = r.open_table(STATE)?;
        for item in t.range(prefix.as_str()..)? {
            let (k, _) = item?;
            let k = k.value();
            if !k.starts_with(&prefix) || !tick() {
                break;
            }
            if std::fs::symlink_metadata(k).is_err() {
                out.push(k.to_string());
            }
        }
        Ok(out)
    }

    pub fn blob_bytes(&self) -> u64 {
        self.blob_bytes.load(Ordering::Relaxed)
    }

    pub fn file_bytes(&self) -> u64 {
        std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> FileMeta {
        FileMeta { size: 10, mode: 0o100644, uid: 0, gid: 0, ino: 42, mtime_ns: 1, ctime_ns: 2, caps: Some("0100000200".into()) }
    }

    #[test]
    fn roundtrip_and_persist() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("s.redb").to_string_lossy().into_owned();
        {
            let s = State::open(&p, 4, 1 << 20).unwrap();
            let e = Entry { hash: [7; 32], stored: Some([9; 32]), meta: meta() };
            s.put("/etc/passwd", e.clone());
            assert_eq!(s.get("/etc/passwd"), Some(e.clone()));
            assert!(s.blob_put(&[9; 32], b"content"));
            s.flush(true).unwrap();
            assert_eq!(s.get("/etc/passwd"), Some(e));
            s.remove("/etc/passwd");
            assert_eq!(s.get("/etc/passwd"), None);
            s.put("/etc/hosts", Entry { hash: [1; 32], stored: None, meta: meta() });
            s.set_complete(true).unwrap();
            s.flush(true).unwrap();
        }
        let s = State::open(&p, 4, 1 << 20).unwrap();
        assert!(s.is_complete());
        assert_eq!(s.get("/etc/passwd"), None);
        assert_eq!(s.get("/etc/hosts").unwrap().hash, [1; 32]);
        assert_eq!(s.blob_get(&[9; 32]).unwrap(), b"content");
        assert_eq!(s.count(), 1);
        // /etc/hosts may exist on the test system; a made-up path does not
        s.put("/does-not/exist/x", Entry { hash: [2; 32], stored: None, meta: meta() });
        assert_eq!(s.missing_under("/does-not").unwrap(), vec!["/does-not/exist/x".to_string()]);
    }

    #[test]
    fn history_of_seen_hashes() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("h.redb").to_string_lossy().into_owned();
        {
            let s = State::open(&p, 4, 1 << 20).unwrap();
            s.remember("/var/www/a.php", &[1; 32]);
            s.remember("/var/www/a.php", &[2; 32]);
            assert!(s.seen_hash("/var/www/a.php", &[1; 32]));
            s.flush(true).unwrap();
            s.remember("/var/www/a.php", &[3; 32]);
            s.flush(true).unwrap();
        }
        let s = State::open(&p, 4, 1 << 20).unwrap();
        for h in [1u8, 2, 3] {
            assert!(s.seen_hash("/var/www/a.php", &[h; 32]), "{h}");
        }
        // only for exactly this path
        assert!(!s.seen_hash("/var/www/b.php", &[1; 32]));
        assert!(!s.seen_hash("/var/www/a.php", &[9; 32]));
        // bounded: oldest versions drop out
        for i in 10..(10 + HISTORY_MAX as u8) {
            s.remember("/var/www/a.php", &[i; 32]);
        }
        s.flush(false).unwrap();
        assert!(!s.seen_hash("/var/www/a.php", &[1; 32]));
        assert!(s.seen_hash("/var/www/a.php", &[10; 32]));
    }

    #[test]
    fn actions_run_once_and_expire() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a.redb").to_string_lossy().into_owned();
        let day = 24 * 3600 * 1_000_000_000i64;
        let t0 = 100 * day;
        {
            let s = State::open(&p, 4, 1 << 20).unwrap();
            assert_eq!(s.action_begin(7, t0).unwrap(), None);
            // still running → not again
            assert_eq!(s.action_begin(7, t0 + 1).unwrap(), Some(ActionRun::Running { ts_ns: t0 }));
            s.action_finish(7, t0 + 2, true, "1.2.3.4 blocked").unwrap();
            assert_eq!(s.action_begin(8, t0 + 3).unwrap(), None); // interrupted (no finish)
        }
        // across a restart
        let s = State::open(&p, 4, 1 << 20).unwrap();
        assert_eq!(s.action_begin(7, t0 + 10).unwrap(), Some(ActionRun::Done { ts_ns: t0 + 2, ok: true, message: "1.2.3.4 blocked".into() }));
        assert!(matches!(s.action_begin(8, t0 + 10).unwrap(), Some(ActionRun::Running { .. })));
        // forgotten after 30 days
        assert_eq!(s.action_begin(9, t0 + 31 * day).unwrap(), None);
        assert_eq!(s.action_begin(7, t0 + 31 * day).unwrap(), None);
        // long message with umlauts: truncated, valid UTF-8
        s.action_finish(10, t0, false, &"ä".repeat(400)).unwrap(); // guard:de-ok UTF-8 test data
        let Some(ActionRun::Done { message, ok, .. }) = s.action_begin(10, t0).unwrap() else { panic!() };
        assert!(!ok && message.len() <= 500 && message.chars().all(|c| c == 'ä')); // guard:de-ok UTF-8 test data
    }

    #[test]
    fn budget() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("b.redb").to_string_lossy().into_owned();
        let s = State::open(&p, 4, 64).unwrap();
        let big: Vec<u8> = (0..10_000u32).flat_map(|i| i.to_le_bytes()).collect();
        assert!(!s.blob_put(&[3; 32], &big), "budget must apply");
    }

    /// A1 (F2): after a change of the redaction rules the diff bases (masked with the old rules) are dropped
    #[test]
    fn old_redaction_bases_are_dropped_on_rule_change() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("s.redb").to_string_lossy().into_owned();
        {
            let s = State::open(&p, 4, 1 << 20).unwrap();
            s.put("/srv/a/.env", Entry { hash: [7; 32], stored: Some([9; 32]), meta: meta() });
            s.put("/srv/a/b", Entry { hash: [8; 32], stored: None, meta: meta() });
            assert!(s.blob_put(&[9; 32], b"STRIPE=sk_live_plaintext"));
            s.flush(true).unwrap();
            // same rule version: nothing is dropped
            assert!(!s.stale_bases);
            let mut txn = s.db.begin_write().unwrap();
            txn.open_table(META).unwrap().insert("redact_version", 1u64).unwrap();
            txn.commit().unwrap();
        }
        let s = State::open(&p, 4, 1 << 20).unwrap();
        let e = s.get("/srv/a/.env").unwrap();
        assert_eq!(e.stored, None, "base dropped");
        assert_eq!(e.hash, [7; 32], "raw hash stays");
        assert!(s.blob_get(&[9; 32]).is_none(), "old blob gone");
        assert_eq!(s.get("/srv/a/b").unwrap().hash, [8; 32]);
        assert_eq!(s.blob_bytes(), 0);
        drop(s);
        // third start with the current version: bases made now stay
        let s = State::open(&p, 4, 1 << 20).unwrap();
        s.put("/srv/a/c", Entry { hash: [1; 32], stored: Some([2; 32]), meta: meta() });
        assert!(s.blob_put(&[2; 32], b"x"));
        s.flush(true).unwrap();
        drop(s);
        let s = State::open(&p, 4, 1 << 20).unwrap();
        assert_eq!(s.get("/srv/a/c").unwrap().stored, Some([2; 32]));
        assert_eq!(s.blob_get(&[2; 32]).unwrap(), b"x");
    }
}
