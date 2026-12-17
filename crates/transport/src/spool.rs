//! Persistent queue (spool) with a hash chain.
//!
//! Every message gets a gapless `seq` when enqueued and
//! `prev_hash` = SHA-256 of the encoded predecessor envelope. The chain continues
//! across restarts (state in the same file). Deletion happens only
//! once the central server has acknowledged up to a `seq`.
//!
//! Hard limit: if the central server is unreachable for a long time, the spool does not grow until the disk is full.
//! Above the limit (`spool_max_mb`, at most 5 % of the free space; the soft limit `spool_mb` that omits contents lies at most
//! at 75 % of it) the **oldest** messages are
//! discarded – file events, contents, metrics and inventory first, only then logins, detections,
//! check reports, action results and heartbeats. The chain stays gapless: everything from the first
//! discarded message on is renumbered and re-chained (never messages currently in flight), and
//! then a lifecycle message `spool_dropped` follows with the number of discarded messages
//! (`detail` = "dropped=N bytes=B total=T limit_mb=L") – so the central server sees the loss.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::Result;
use prost::Message;
use redb::{Database, Durability, ReadableTable, ReadableTableMetadata, TableDefinition};
use sha2::Digest;
use tyrosd_proto::{envelope::Body, Envelope};

const ITEMS: TableDefinition<u64, &[u8]> = TableDefinition::new("items");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

/// THE default of the hard spool limit (agent.toml `spool_max_mb`; the config default is derived from this constant).
///
/// OWNER DECISION PENDING (0.9.18 review M3): 128 MB (since 0.9.18; before: 512 MB) or 256 MB. With heavy file churn
/// (about 20 MB/hour of encoded events) 128 MB is only about 6 hours of central-service outage before the oldest
/// file events are discarded (logins/detections last, always reported as `spool_dropped`); 256 MB would be about 12 hours.
/// `install.sh` does not write `spool_max_mb`, so every existing server gets this default after an update.
/// The soft limit (omit contents/diffs) is always at most 75 % of the hard limit ([`soft_of`]).
pub const DEFAULT_HARD_MAX: u64 = 128 * 1024 * 1024;
/// the soft limit (`spool_mb`: contents and diffs are omitted above it) is at most 75 % of the hard limit (and of the
/// effective limit derived from the free space), so omitting content always comes before discarding messages
pub fn soft_of(hard: u64) -> u64 {
    hard / 4 * 3
}
/// after a healed spool the chain continues at least this far above the highest `seq` ever known (see [`reseed_floor`])
pub const RESEED_RESERVE: u64 = 1_000_000;
/// the central server stores `seq` as a signed 64-bit number: never continue above half of it (no overflow)
const SEQ_CEILING: u64 = (i64::MAX as u64) / 2;
/// the highest known `seq` is written to the side file at most this often
const HWM_EVERY: Duration = Duration::from_secs(60);
/// ... or earlier, once `seq` is this far above the value in the side file (at least [`HWM_FAR_MIN`] apart)
const HWM_STEP: u64 = 100_000;
const HWM_FAR_MIN: Duration = Duration::from_secs(5);
/// a failing write of the side file is logged at most this often
const HWM_ERR_LOG: Duration = Duration::from_secs(600);
/// smallest hard limit (configuration)
const MIN_HARD_MAX: u64 = 64 * 1024;
/// lower bound of the limit derived from free space (otherwise nothing would work on an almost full disk)
const DISK_FLOOR: u64 = 4 * 1024 * 1024;
/// after discarding, the spool is at most this full (percent of the limit) – so that re-chaining is rare
const DROP_TARGET_PCT: u64 = 80;
/// the spool file is compacted at the start only if larger than this (and far larger than its content)
const COMPACT_MIN: u64 = 32 * 1024 * 1024;
/// how often the free space is re-determined
const DISK_RECHECK: Duration = Duration::from_secs(60);

struct Chain {
    /// last seq
    seq: u64,
    /// hash of the last envelope
    hash: Vec<u8>,
    /// bytes used (encoded envelopes)
    bytes: u64,
    /// highest seq that the sender has read and the central server has not yet acknowledged – up to it nothing is
    /// discarded or renumbered
    inflight: u64,
    /// highest seq the central server has acknowledged (since this start; for the side file `.hwm`)
    acked: u64,
    /// effective hard limit and the time it was determined
    cap: u64,
    cap_at: Option<Instant>,
}

/// Read access to the open database (see [`Spool::db`])
struct DbGuard<'a>(std::sync::RwLockReadGuard<'a, Option<Database>>);

impl std::ops::Deref for DbGuard<'_> {
    type Target = Database;
    fn deref(&self) -> &Database {
        // checked in `Spool::db()`
        self.0.as_ref().expect("database open")
    }
}

/// Is this a failure of the storage (disk full, I/O error, handle poisoned by an earlier one) and not of our own logic?
fn is_storage_error(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.is::<redb::StorageError>() || c.is::<redb::CommitError>() || c.is::<redb::TransactionError>() || c.is::<redb::TableError>()
    })
}

pub struct Spool {
    /// `None` only while the file is being reopened after an I/O error
    db: std::sync::RwLock<Option<Database>>,
    /// a storage failure happened: reopen the file at the next opportunity
    broken: std::sync::atomic::AtomicBool,
    last_reopen: Mutex<Option<Instant>>,
    /// last time the high-water mark was written to `<path>.hwm`
    hwm_at: Mutex<Option<Instant>>,
    /// highest `seq` that is in the side file (written successfully), and the step after which it is written early
    hwm_written: std::sync::atomic::AtomicU64,
    hwm_step: u64,
    /// last time a failing write of the side file was logged
    hwm_err_log: Mutex<Option<Instant>>,
    path: String,
    chain: Mutex<Chain>,
    /// soft limit: above it contents/diffs are omitted
    pub max_bytes: u64,
    /// hard limit (configured); additionally at most 5 % of the free space is effective
    pub hard_max: u64,
    dir: String,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SpoolStats {
    pub items: u64,
    pub bytes: u64,
    pub last_seq: u64,
    /// messages discarded in total because of the hard limit (since the spool was created)
    pub dropped_total: u64,
}

fn u64_from(b: &[u8]) -> u64 {
    b.try_into().map(u64::from_le_bytes).unwrap_or(0)
}

/// Effective hard limit: configured, but at most 5 % of the free space (our own bytes count as free,
/// otherwise the limit would shrink as we grow), and at least `DISK_FLOOR`.
pub fn effective_cap(hard_max: u64, disk_free: Option<u64>, own_bytes: u64) -> u64 {
    match disk_free {
        Some(f) => hard_max.min((f.saturating_add(own_bytes) / 20).max(DISK_FLOOR)),
        None => hard_max,
    }
}

/// free space (available to non-root) on the file system of `dir`
fn disk_free(dir: &str) -> Option<u64> {
    let c = std::ffi::CString::new(dir).ok()?;
    // SAFETY: valid C string and pointer, return value checked
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}

/// Field number of the content (oneof `body`, tags 10–18) from the encoded envelope, without decoding everything
fn body_tag(raw: &[u8]) -> Option<u32> {
    fn varint(b: &[u8], i: &mut usize) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let x = *b.get(*i)?;
            *i += 1;
            v |= u64::from(x & 0x7f) << shift;
            if x & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }
    let mut i = 0;
    while i < raw.len() {
        let key = varint(raw, &mut i)?;
        let (field, wire) = ((key >> 3) as u32, key & 7);
        if field >= 10 {
            return Some(field);
        }
        match wire {
            0 => {
                varint(raw, &mut i)?;
            }
            1 => i += 8,
            2 => {
                let l = varint(raw, &mut i)? as usize;
                i = i.checked_add(l)?;
            }
            5 => i += 4,
            _ => return None,
        }
    }
    None
}

/// Kept longer: heartbeat (13), check (14), login (15), detection (17), action result (18), unknown.
/// Discarded first: file event (10), content (11), metrics (12), inventory (16).
fn important(raw: &[u8]) -> bool {
    !matches!(body_tag(raw), Some(10 | 11 | 12 | 16))
}

static COMPACT_FAILED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(test)]
static TEST_COMPACT_PANIC: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn now_s() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// `<spool path>.<ext>` (side files `reseed` and `hwm`)
fn side_path(path: &str, ext: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("{path}.{ext}"))
}

/// `key=value` lines of a small side file; missing or unreadable file gives an empty map
/// (only a regular file of at most 4 KB is read, never a FIFO or device: `tyrosd_core::heal::read_small`, review N7)
fn read_kv(p: &std::path::Path) -> std::collections::HashMap<String, u64> {
    let Some(text) = tyrosd_core::heal::read_small(p) else { return Default::default() };
    text.lines().filter_map(|l| l.split_once('=')).filter_map(|(k, v)| Some((k.trim().to_string(), v.trim().parse().ok()?))).collect()
}

/// highest `seq` ever seen for the spool at `path` (own or acknowledged), 0 if unknown
fn read_hwm(path: &str) -> u64 {
    let kv = read_kv(&side_path(path, "hwm"));
    kv.get("seq").copied().unwrap_or(0).max(kv.get("acked").copied().unwrap_or(0))
}

/// First `seq` of a chain that continues after a healed spool: the Unix time (a lower bound that needs no state, but is
/// NOT safe on its own: more than one message per second, several healings, a host without a clock or with a wrong clock
/// at boot) or the highest `seq` ever known plus [`RESEED_RESERVE`], whichever is larger; never above `SEQ_CEILING`.
pub fn reseed_floor(now_s: u64, hwm: u64) -> u64 {
    now_s.max(if hwm > 0 { hwm.saturating_add(RESEED_RESERVE) } else { 0 }).min(SEQ_CEILING)
}

impl Spool {
    pub fn open(path: &str, max_bytes: u64) -> Result<Spool> {
        Self::open_limited(path, max_bytes, DEFAULT_HARD_MAX)
    }

    /// `max_bytes` = soft limit (omit contents), `hard_max` = hard limit (discard oldest messages). The soft limit is
    /// lowered to at most 75 % of the hard limit.
    pub fn open_limited(path: &str, max_bytes: u64, hard_max: u64) -> Result<Spool> {
        Self::open_with(path, max_bytes, hard_max, COMPACT_MIN)
    }

    /// Create/open the file with its two tables and read the chain state.
    fn init_db(path: &str) -> Result<(Database, u64, Vec<u8>, u64)> {
        let db = Database::builder().set_cache_size(4 * 1024 * 1024).create(path)?;
        let txn = db.begin_write()?;
        {
            txn.open_table(ITEMS)?;
            txn.open_table(META)?;
        }
        txn.commit()?;
        let (seq, hash, bytes) = Self::read_meta(&db)?;
        Ok((db, seq, hash, bytes))
    }

    fn open_with(path: &str, max_bytes: u64, hard_max: u64, compact_min: u64) -> Result<Spool> {
        let dir = match std::path::Path::new(path).parent() {
            Some(d) if !d.as_os_str().is_empty() => {
                std::fs::create_dir_all(d)?;
                d.to_string_lossy().into_owned()
            }
            _ => ".".into(),
        };
        let (mut db, mut seq, mut hash, mut bytes) = Self::init_db(path)?;
        // 0.9.18 (F3): after a long backlog the file stays at its high-water mark although the messages are gone (redb never
        // shrinks a file by itself; measured up to 4 times the limit while discarding). Compact it once at the start if it is
        // far larger than its content. The compaction is caught on its own (review M4): an error or a panic there does not
        // say the file is damaged - the agent starts without compaction and nothing is moved aside. As the state of the
        // handle after a failed compaction is not known, the file is opened anew, and no further compaction is tried
        // in this process.
        let len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        if !COMPACT_FAILED.load(std::sync::atomic::Ordering::Relaxed) && len > compact_min && len > bytes.saturating_mul(3).saturating_add(compact_min / 2) {
            let t = Instant::now();
            let r = tyrosd_core::guard::catching(|| {
                #[cfg(test)]
                if TEST_COMPACT_PANIC.swap(false, std::sync::atomic::Ordering::Relaxed) {
                    panic!("test: compaction panics");
                }
                db.compact()
            });
            let failed = match r {
                Ok(Ok(_)) => {
                    tyrosd_core::elog!(
                        "[tyrosecd] spool compacted: {} MB -> {} MB in {} ms",
                        len >> 20,
                        std::fs::metadata(path).map(|m| m.len()).unwrap_or(0) >> 20,
                        t.elapsed().as_millis()
                    );
                    None
                }
                Ok(Err(e)) => Some(format!("{e}")),
                Err(p) => Some(format!("internal error: {p}")),
            };
            if let Some(why) = failed {
                COMPACT_FAILED.store(true, std::sync::atomic::Ordering::Relaxed);
                tyrosd_core::elog!("[tyrosecd] spool not compacted ({why}) - continuing without compaction, the file is not touched");
                // the destructor can panic after an aborted compaction (review N5): caught, so that a healthy spool is never
                // mistaken for a damaged one by the outer `open_healing`
                let _ = tyrosd_core::guard::catching(|| drop(db));
                // a failure here is NOT reported as damage (plain text, no redb error type): the file was fine before the compaction
                match tyrosd_core::guard::catching(|| Self::init_db(path)) {
                    Ok(Ok(v)) => (db, seq, hash, bytes) = v,
                    Ok(Err(e)) => anyhow::bail!("spool cannot be reopened after a failed compaction: {e:#}"),
                    Err(p) => anyhow::bail!("spool cannot be reopened after a failed compaction: internal error {p}"),
                }
            }
        }
        let hard_max = hard_max.max(MIN_HARD_MAX);
        let max_bytes = max_bytes.min(soft_of(hard_max));
        let chain = Chain { seq, hash, bytes, inflight: 0, acked: 0, cap: hard_max, cap_at: None };
        Ok(Spool {
            db: std::sync::RwLock::new(Some(db)),
            broken: Default::default(),
            last_reopen: Mutex::new(None),
            hwm_at: Mutex::new(None),
            hwm_written: Default::default(),
            hwm_step: HWM_STEP,
            hwm_err_log: Mutex::new(None),
            path: path.to_string(),
            chain: Mutex::new(chain),
            max_bytes,
            hard_max,
            dir,
        })
    }

    /// Like [`Spool::open_limited`], but a **damaged** spool file is moved aside (`spool.redb.corrupt-<time>`, see
    /// `tyrosd_core::heal`) and a fresh spool is started (0.9.18). The unsent messages of the damaged file are lost; that is
    /// reported to the central server as `spool_dropped` (`reason=corrupt_spool`). The new chain continues with a `seq`
    /// far above anything the old one can have reached ([`reseed_floor`]): the central server skips every `seq` it already
    /// has (it takes them for duplicates), so starting again at 1 would silently swallow all new messages.
    ///
    /// Healing is two steps (move aside, create anew) and the process can end or the second step can fail in between
    /// (disk full is the usual cause of the damage). Therefore a durable marker `<spool>.reseed` is written **before** the
    /// file is moved; it is removed only after the new chain has been started and made durable. Every start looks for it,
    /// so a retry or a restart continues the same healing (review H1).
    pub fn open_healing(path: &str, max_bytes: u64, hard_max: u64) -> Result<(Spool, Option<tyrosd_core::heal::Healed>)> {
        Self::open_healing_with(path, || Self::open_limited(path, max_bytes, hard_max))
    }

    fn open_healing_with(path: &str, open: impl FnMut() -> Result<Spool>) -> Result<(Spool, Option<tyrosd_core::heal::Healed>)> {
        let marker = side_path(path, "reseed");
        let (s, healed) = tyrosd_core::heal::open_healing_hook(
            path,
            "spool",
            |_reason| {
                // before the rename: the marker survives a failing second step and the end of the process
                let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                let old = read_kv(&marker);
                let floor = reseed_floor(now_s(), read_hwm(path)).max(old.get("floor").copied().unwrap_or(0)).min(SEQ_CEILING);
                let size = if size > 0 { size } else { old.get("size").copied().unwrap_or(0) };
                // on a full disk the agent's own old copies are removed first and the write is tried once more (review N2)
                tyrosd_core::heal::write_atomic_freeing(&marker, format!("floor={floor}\nsize={size}\n").as_bytes(), std::path::Path::new(path))
                    .map_err(|e| anyhow::anyhow!("cannot write the reseed marker {}: {e}", marker.display()))
            },
            open,
        )?;
        s.finish_reseed(&marker)?;
        s.write_hwm(true);
        Ok((s, healed))
    }

    /// If a reseed marker is pending (this start or an earlier one): continue the chain high and tell the central server.
    ///
    /// Also without a marker (review N4): a spool at `seq` 0 although the side file `.hwm` knows a chain (the file was removed
    /// or lost, e.g. by the administrator or a file-system journal after a power loss) would start again at 1, and the
    /// central server skips every `seq` it already has - silently. That is handled like a healing, reported with
    /// `reason=missing_spool` (the control center should raise an alert for it, like for a sequence going backwards).
    fn finish_reseed(&self, marker: &std::path::Path) -> Result<()> {
        let has_marker = std::fs::symlink_metadata(marker).is_ok();
        let kv = if has_marker { read_kv(marker) } else { Default::default() };
        let mut reason = "corrupt_spool";
        {
            let mut c = self.chain.lock().unwrap();
            if c.seq > 0 {
                // a live chain: the marker is left over (the healing was completed but the marker could not be removed, or the
                // move was refused) - nothing to continue
                drop(c);
                if has_marker {
                    let _ = std::fs::remove_file(marker);
                }
                return Ok(());
            }
            if !has_marker {
                if read_hwm(&self.path) == 0 {
                    return Ok(()); // a really new spool
                }
                reason = "missing_spool";
                tyrosd_core::elog!("[tyrosecd] spool file is new, but an earlier chain is known: continuing above it (reason=missing_spool)");
            }
            let floor = reseed_floor(now_s(), read_hwm(&self.path)).max(kv.get("floor").copied().unwrap_or(0)).min(SEQ_CEILING);
            // in memory only: the first push writes `last_seq` and the message in ONE transaction, so a crash before that
            // leaves a spool at seq 0 with the marker still in place - the next start does it again
            c.seq = floor;
        }
        let size = kv.get("size").copied().unwrap_or(0);
        let detail = if size > 0 {
            format!("dropped=unknown bytes={size} total=unknown reason={reason}")
        } else {
            format!("dropped=unknown bytes=unknown total=unknown reason={reason}")
        };
        // `sync` makes the message (and with it the new `last_seq`) durable BEFORE the marker is removed
        let r = self
            .push(tyrosd_core::now_ns(), Body::Lifecycle(tyrosd_proto::Lifecycle { kind: "spool_dropped".into(), host: None, detail }))
            .and_then(|_| self.sync());
        if let Err(e) = r {
            // the marker stays; the next attempt starts again from the marker
            return Err(e.context("starting the new spool chain"));
        }
        if has_marker {
            std::fs::remove_file(marker).map_err(|e| anyhow::anyhow!("cannot remove the reseed marker: {e}"))?;
        }
        Ok(())
    }

    /// Tell the central server that the state file was damaged and the baseline is rebuilt (lifecycle `state_healed`) and make
    /// it durable at once (review N1: not after the minutes the monitoring takes to set up).
    pub fn push_state_healed(&self, h: &tyrosd_core::heal::Healed) -> Result<()> {
        let reason: String = h.reason.chars().take(150).collect();
        let kept = if h.kept_as.is_some() { "kept" } else { "removed" };
        self.push(
            tyrosd_core::now_ns(),
            Body::Lifecycle(tyrosd_proto::Lifecycle {
                kind: "state_healed".into(),
                host: None,
                detail: format!("reason=state_file_damaged baseline=rebuilt size={} old_file={kept} cause={reason}", h.size),
            }),
        )?;
        self.sync()
    }

    /// Remember the highest `seq` known (own and acknowledged) in the side file `<spool>.hwm`: the spool file itself can
    /// be the damaged one. At most once a minute, only when it changed – earlier (but not more often than every 5 s) once `seq`
    /// is more than [`HWM_STEP`] above what is in the file (review N3: with a failing disk the timer alone could leave the file
    /// hours behind). A failing write is logged at most every 10 minutes; the next attempt tries again.
    fn write_hwm(&self, force: bool) {
        use std::sync::atomic::Ordering::Relaxed;
        let (seq, acked) = {
            let c = self.chain.lock().unwrap_or_else(|e| e.into_inner());
            (c.seq, c.acked)
        };
        let far = seq.saturating_sub(self.hwm_written.load(Relaxed)) > self.hwm_step;
        {
            let mut t = self.hwm_at.lock().unwrap_or_else(|e| e.into_inner());
            let age = t.map(|t| t.elapsed());
            if !force && age.is_some_and(|a| a < HWM_EVERY && !(far && a >= HWM_FAR_MIN)) {
                return;
            }
            *t = Some(Instant::now());
        }
        let old = read_kv(&side_path(&self.path, "hwm"));
        let (seq, acked) = (seq.max(old.get("seq").copied().unwrap_or(0)), acked.max(old.get("acked").copied().unwrap_or(0)));
        if old.get("seq") == Some(&seq) && old.get("acked") == Some(&acked) {
            self.hwm_written.fetch_max(seq, Relaxed);
            return;
        }
        match tyrosd_core::heal::write_atomic(&side_path(&self.path, "hwm"), format!("seq={seq}\nacked={acked}\n").as_bytes()) {
            Ok(()) => {
                self.hwm_written.fetch_max(seq, Relaxed);
            }
            Err(e) => {
                let mut l = self.hwm_err_log.lock().unwrap_or_else(|e| e.into_inner());
                if l.is_none_or(|t| t.elapsed() >= HWM_ERR_LOG) {
                    *l = Some(Instant::now());
                    tyrosd_core::elog!(
                        "[tyrosecd] cannot write {} ({e}) - a healed spool would continue its chain from the clock only; trying again",
                        side_path(&self.path, "hwm").display()
                    );
                }
            }
        }
    }

    /// Write the side file now (orderly end of the agent, review N3): the next start finds the current high-water mark even
    /// if the last periodic write is up to a minute old.
    pub fn flush_hwm(&self) {
        self.write_hwm(true);
    }

    /// effective hard limit (free space re-determined at most once per minute)
    fn cap(&self, c: &mut Chain) -> u64 {
        if c.cap_at.is_none_or(|t| t.elapsed() >= DISK_RECHECK) {
            c.cap = effective_cap(self.hard_max, disk_free(&self.dir), c.bytes);
            c.cap_at = Some(Instant::now());
        }
        c.cap
    }

    /// Enqueue a message. Returns the assigned `seq`.
    pub fn push(&self, ts_ns: i64, body: Body) -> Result<u64> {
        self.maybe_reopen();
        let r = self.push_inner(ts_ns, body);
        self.note(r)
    }

    fn push_inner(&self, ts_ns: i64, body: Body) -> Result<u64> {
        let mut c = self.chain.lock().unwrap();
        let mut env = Envelope { seq: 0, prev_hash: c.hash.clone(), ts_ns, body: Some(body) };
        let need = env.encoded_len() as u64 + 16;
        let cap = self.cap(&mut c);
        if c.bytes + need > cap {
            let target = (cap / 100 * DROP_TARGET_PCT).saturating_sub(need + 1024);
            let need_free = c.bytes.saturating_sub(target);
            let (n, freed) = self.drop_oldest(&mut c, need_free)?;
            if n > 0 {
                let total = self.meta_u64("dropped_total") + n;
                // logged at most every 10 minutes (every discard round used to write a line; the central server is told
                // with the `spool_dropped` message anyway)
                static LAST_LOG_S: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let now_s = (ts_ns / 1_000_000_000).max(1) as u64;
                let last = LAST_LOG_S.load(std::sync::atomic::Ordering::Relaxed);
                if last == 0 || now_s.abs_diff(last) >= 600 {
                    LAST_LOG_S.store(now_s, std::sync::atomic::Ordering::Relaxed);
                    tyrosd_core::elog!(
                        "[tyrosecd] spool full (limit {} KB, central service unreachable?): {n} oldest messages ({} KB) dropped, {total} in total since the spool was created (further rounds are logged every 10 min)",
                        cap >> 10,
                        freed >> 10
                    );
                }
                let detail = format!("dropped={n} bytes={freed} total={total} limit_mb={}", cap >> 20);
                let marker = Body::Lifecycle(tyrosd_proto::Lifecycle { kind: "spool_dropped".into(), host: None, detail });
                let mark = Envelope { seq: c.seq + 1, prev_hash: c.hash.clone(), ts_ns, body: Some(marker) };
                self.insert(&mut c, mark, Some(total))?;
            }
        }
        env.seq = c.seq + 1;
        env.prev_hash = c.hash.clone();
        self.insert(&mut c, env, None)
    }

    fn insert(&self, c: &mut Chain, env: Envelope, dropped_total: Option<u64>) -> Result<u64> {
        let enc = env.encode_to_vec();
        let hash = sha2::Sha256::digest(&enc).to_vec();
        let db = self.db()?;
        let mut txn = db.begin_write()?;
        // group commit: durability (fsync) is done by `sync()` in the sender thread (≤ 1 s)
        txn.set_durability(Durability::None);
        {
            let mut t = txn.open_table(ITEMS)?;
            t.insert(env.seq, enc.as_slice())?;
            let mut m = txn.open_table(META)?;
            m.insert("last_seq", env.seq.to_le_bytes().as_slice())?;
            m.insert("last_hash", hash.as_slice())?;
            m.insert("bytes", (c.bytes + enc.len() as u64).to_le_bytes().as_slice())?;
            if let Some(d) = dropped_total {
                m.insert("dropped_total", d.to_le_bytes().as_slice())?;
            }
        }
        txn.commit()?;
        c.seq = env.seq;
        c.hash = hash;
        c.bytes += enc.len() as u64;
        Ok(env.seq)
    }

    /// Free at least `need` bytes by discarding the oldest messages – unimportant ones first, important ones only if
    /// those are not enough. Messages in flight (`inflight`) stay untouched. Everything from the first
    /// discarded message on is renumbered and re-chained without gaps. Returns (count, bytes).
    fn drop_oldest(&self, c: &mut Chain, need: u64) -> Result<(u64, u64)> {
        if need == 0 {
            return Ok((0, 0));
        }
        let from = c.inflight + 1;
        let db = self.db()?;
        // 1st pass (read-only): how much can be gained from the unimportant ones?
        let low_total = {
            let r = db.begin_read()?;
            let t = r.open_table(ITEMS)?;
            let mut low = 0u64;
            for item in t.range(from..)? {
                let (_, v) = item?;
                if !important(v.value()) {
                    low += v.value().len() as u64;
                }
            }
            low
        };
        let need_low = need.min(low_total);
        let need_high = need - need_low;
        let (mut freed_low, mut freed_high, mut n) = (0u64, 0u64, 0u64);
        // new number and predecessor hash (set from the first discarded message on)
        let mut rechain: Option<(u64, Vec<u8>)> = None;
        let mut txn = db.begin_write()?;
        txn.set_durability(Durability::None);
        {
            let mut t = txn.open_table(ITEMS)?;
            let mut cursor = from;
            loop {
                // read piece by piece (never the whole spool in memory); new numbers are ≤ old ones,
                // so they lie behind `cursor`
                let chunk: Vec<(u64, Vec<u8>)> =
                    t.range(cursor..)?.take(512).filter_map(|r| r.ok()).map(|(k, v)| (k.value(), v.value().to_vec())).collect();
                let Some(last) = chunk.last().map(|x| x.0) else { break };
                for (k, raw) in chunk {
                    let len = raw.len() as u64;
                    let drop = if important(&raw) {
                        let d = freed_high < need_high;
                        if d {
                            freed_high += len;
                        }
                        d
                    } else {
                        let d = freed_low < need_low;
                        if d {
                            freed_low += len;
                        }
                        d
                    };
                    if drop {
                        if rechain.is_none() {
                            // chain from here: same seq and same predecessor as the first discarded message
                            let e = Envelope::decode(raw.as_slice())?;
                            rechain = Some((k, e.prev_hash));
                        }
                        t.remove(k)?;
                        n += 1;
                        continue;
                    }
                    let Some((next, prev)) = rechain.as_mut() else { continue }; // before the first gap: unchanged
                    t.remove(k)?;
                    let Ok(mut e) = Envelope::decode(raw.as_slice()) else {
                        // unreadable: discard it too instead of breaking the chain
                        freed_low += len;
                        n += 1;
                        continue;
                    };
                    e.seq = *next;
                    e.prev_hash = std::mem::take(prev);
                    let enc = e.encode_to_vec();
                    t.insert(*next, enc.as_slice())?;
                    // size may change slightly (shorter seq varint)
                    freed_low += len;
                    freed_low = freed_low.saturating_sub(enc.len() as u64);
                    *prev = sha2::Sha256::digest(&enc).to_vec();
                    *next += 1;
                }
                cursor = last + 1;
            }
        }
        let Some((next, prev)) = rechain else {
            txn.abort()?;
            return Ok((0, 0));
        };
        let freed = freed_low + freed_high;
        let bytes = c.bytes.saturating_sub(freed);
        let (seq, hash) = (next - 1, prev);
        {
            let mut m = txn.open_table(META)?;
            m.insert("last_seq", seq.to_le_bytes().as_slice())?;
            m.insert("last_hash", hash.as_slice())?;
            m.insert("bytes", bytes.to_le_bytes().as_slice())?;
        }
        txn.commit()?;
        c.seq = seq;
        c.hash = hash;
        c.bytes = bytes;
        Ok((n, freed))
    }

    fn meta_u64(&self, k: &str) -> u64 {
        let Ok(db) = self.db() else { return 0 };
        let v = db
            .begin_read()
            .ok()
            .and_then(|r| r.open_table(META).ok())
            .and_then(|m| m.get(k).ok().flatten().map(|g| u64_from(g.value())))
            .unwrap_or(0);
        v
    }

    /// Guard on the database; fails while the file is closed after an I/O error and not yet reopened.
    fn db(&self) -> Result<DbGuard<'_>> {
        let g = self.db.read().unwrap_or_else(|e| e.into_inner());
        if g.is_none() {
            anyhow::bail!("spool closed after an I/O error, will be reopened");
        }
        Ok(DbGuard(g))
    }

    /// Remember a storage failure (disk full, I/O error): redb refuses every further call on that handle ("Previous I/O error
    /// occurred. Please close and re-open the database"), so the handle is replaced by `maybe_reopen`.
    fn note<T>(&self, r: Result<T>) -> Result<T> {
        if let Err(e) = &r {
            if is_storage_error(e) {
                self.broken.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        r
    }

    /// After a storage failure: close and reopen the file (0.9.18: before, a full data directory left the spool in the error
    /// state until the next restart, the central server got nothing any more although space was available again).
    /// At most every 30 s and only if at least `2 * DISK_FLOOR` bytes are free; a failed attempt changes nothing.
    fn maybe_reopen(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        if !self.broken.load(Relaxed) {
            return;
        }
        {
            let mut t = self.last_reopen.lock().unwrap_or_else(|e| e.into_inner());
            if t.is_some_and(|t| t.elapsed() < Duration::from_secs(30)) {
                return;
            }
            *t = Some(Instant::now());
        }
        if disk_free(&self.dir).is_some_and(|f| f < 2 * DISK_FLOOR) {
            return;
        }
        let mut c = self.chain.lock().unwrap();
        let mut g = self.db.write().unwrap_or_else(|e| e.into_inner());
        *g = None; // closes the file and releases its lock
        let opened = tyrosd_core::guard::catching(|| -> Result<(Database, u64, Vec<u8>, u64)> {
            let db = Database::builder().set_cache_size(4 * 1024 * 1024).create(&self.path)?;
            let txn = db.begin_write()?;
            {
                txn.open_table(ITEMS)?;
                txn.open_table(META)?;
            }
            txn.commit()?;
            let (seq, hash, bytes) = Self::read_meta(&db)?;
            Ok((db, seq, hash, bytes))
        });
        match opened {
            Ok(Ok((db, seq, hash, bytes))) => {
                c.seq = seq;
                c.hash = hash;
                c.bytes = bytes;
                *g = Some(db);
                self.broken.store(false, Relaxed);
                tyrosd_core::elog!("[tyrosecd] spool reopened after an I/O error (disk full?), {} KB queued", bytes >> 10);
            }
            Ok(Err(e)) => tyrosd_core::elog!("[tyrosecd] spool cannot be reopened yet: {e:#} (next attempt in 30 s)"),
            Err(p) => tyrosd_core::elog!("[tyrosecd] spool cannot be reopened yet: internal error {p} (next attempt in 30 s)"),
        }
    }

    fn read_meta(db: &Database) -> Result<(u64, Vec<u8>, u64)> {
        let r = db.begin_read()?;
        let m = r.open_table(META)?;
        let seq = m.get("last_seq")?.map(|g| u64_from(g.value())).unwrap_or(0);
        let hash = m.get("last_hash")?.map(|g| g.value().to_vec()).unwrap_or_default();
        let bytes = m.get("bytes")?.map(|g| u64_from(g.value())).unwrap_or(0);
        Ok((seq, hash, bytes))
    }

    /// Make everything enqueued so far durable (fsync).
    pub fn sync(&self) -> Result<()> {
        self.maybe_reopen();
        let r: Result<()> = (|| {
            let db = self.db()?;
            let mut txn = db.begin_write()?;
            txn.set_durability(Durability::Immediate);
            txn.commit()?;
            Ok(())
        })();
        if r.is_ok() {
            self.write_hwm(false);
        }
        self.note(r)
    }

    /// Is there still room for a message of this size (with content/diff)?
    pub fn has_room(&self, n: usize) -> bool {
        let mut c = self.chain.lock().unwrap();
        let cap = self.cap(&mut c);
        c.bytes + n as u64 <= self.max_bytes.min(soft_of(cap))
    }

    /// Oldest messages (already encoded) up to the limits. They count as in flight until the next `ack`
    /// and are neither discarded nor renumbered until then.
    pub fn peek(&self, max_items: usize, max_bytes: usize) -> Result<Vec<(u64, Vec<u8>)>> {
        self.maybe_reopen();
        let r = self.peek_inner(max_items, max_bytes);
        self.note(r)
    }

    fn peek_inner(&self, max_items: usize, max_bytes: usize) -> Result<Vec<(u64, Vec<u8>)>> {
        let mut c = self.chain.lock().unwrap();
        let db = self.db()?;
        let r = db.begin_read()?;
        let t = r.open_table(ITEMS)?;
        let mut out = Vec::new();
        let mut bytes = 0;
        for item in t.iter()? {
            let (k, v) = item?;
            let v = v.value();
            if !out.is_empty() && (out.len() >= max_items || bytes + v.len() > max_bytes) {
                break;
            }
            bytes += v.len();
            out.push((k.value(), v.to_vec()));
        }
        if let Some((k, _)) = out.last() {
            c.inflight = c.inflight.max(*k);
        }
        Ok(out)
    }

    /// Remove everything up to and including `seq` (acknowledged by the central server).
    pub fn ack(&self, seq: u64) -> Result<u64> {
        self.maybe_reopen();
        let r = self.ack_inner(seq);
        if r.is_ok() {
            self.write_hwm(false);
        }
        self.note(r)
    }

    fn ack_inner(&self, seq: u64) -> Result<u64> {
        let mut c = self.chain.lock().unwrap();
        let db = self.db()?;
        let mut freed = 0u64;
        let mut n = 0u64;
        let mut txn = db.begin_write()?;
        txn.set_durability(Durability::Immediate);
        {
            let mut t = txn.open_table(ITEMS)?;
            let keys: Vec<(u64, usize)> = t
                .range(..=seq)?
                .filter_map(|r| r.ok())
                .map(|(k, v)| (k.value(), v.value().len()))
                .collect();
            for (k, len) in keys {
                t.remove(k)?;
                freed += len as u64;
                n += 1;
            }
            let mut m = txn.open_table(META)?;
            m.insert("bytes", c.bytes.saturating_sub(freed).to_le_bytes().as_slice())?;
        }
        txn.commit()?;
        c.bytes = c.bytes.saturating_sub(freed);
        c.acked = c.acked.max(seq);
        // the central server's response has arrived: nothing in flight any more
        // (the sender reads again only afterwards)
        c.inflight = 0;
        Ok(n)
    }

    pub fn stats(&self) -> SpoolStats {
        let c = self.chain.lock().unwrap();
        let items = match self.db() {
            Ok(db) => {
                let n = db.begin_read().ok().and_then(|r| r.open_table(ITEMS).ok()).and_then(|t| t.len().ok()).unwrap_or(0);
                n
            }
            Err(_) => 0,
        };
        SpoolStats { items, bytes: c.bytes, last_seq: c.seq, dropped_total: self.meta_u64("dropped_total") }
    }
}

/// Verifies a sequence of envelopes (for tests and the ingest).
pub fn verify_chain(prev_seq: u64, prev_hash: &[u8], items: &[Vec<u8>]) -> std::result::Result<(u64, Vec<u8>), String> {
    let mut seq = prev_seq;
    let mut hash = prev_hash.to_vec();
    for raw in items {
        let e = Envelope::decode(raw.as_slice()).map_err(|e| e.to_string())?;
        if e.seq != seq + 1 {
            return Err(format!("gap: expected seq {}, got {}", seq + 1, e.seq));
        }
        if e.prev_hash != hash {
            return Err(format!("chain broken at seq {}", e.seq));
        }
        seq = e.seq;
        hash = sha2::Sha256::digest(raw).to_vec();
    }
    Ok((seq, hash))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tyrosd_proto::{FileEvent, Lifecycle, LoginEvent};

    /// serialises the tests that touch the process-wide statics (`COMPACT_FAILED`, `TEST_COMPACT_PANIC`)
    static STATICS: Mutex<()> = Mutex::new(());

    /// measured (x86_64, 2/8/16/64 MB limit): while discarding, the file grows to 4-5 times the limit plus a fixed part of up
    /// to about 34 MB (redb allocates in large steps: 34 MB at a 2 MB limit, 68 MB at 8 and 16 MB, 270 MB at 64 MB); the old
    /// bound `40 x limit` was ten times too loose to notice a regression
    const FILE_FACTOR_MAX: u64 = 5;
    const FILE_FIXED_MAX: u64 = 48 << 20;

    fn body(k: &str) -> Body {
        Body::Lifecycle(Lifecycle { kind: k.into(), host: None, detail: String::new() })
    }

    fn file(i: usize) -> Body {
        Body::File(FileEvent { op: "MODIFY".into(), path: format!("/var/www/{i}/{}", "x".repeat(900)), ..Default::default() })
    }

    fn login(ip: &str) -> Body {
        Body::Login(LoginEvent { service: "ssh".into(), success: true, user: "root".into(), ip: ip.into(), count: 1, ..Default::default() })
    }

    fn all(s: &Spool) -> Vec<Vec<u8>> {
        s.peek(usize::MAX, usize::MAX).unwrap().into_iter().map(|(_, v)| v).collect()
    }

    #[test]
    fn chain_survives_restart_and_ack() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("spool.redb").to_string_lossy().into_owned();
        {
            let s = Spool::open(&p, 1 << 20).unwrap();
            assert_eq!(s.push(1, body("start")).unwrap(), 1);
            assert_eq!(s.push(2, body("a")).unwrap(), 2);
        }
        let s = Spool::open(&p, 1 << 20).unwrap();
        assert_eq!(s.push(3, body("b")).unwrap(), 3);
        let items: Vec<Vec<u8>> = s.peek(10, 1 << 20).unwrap().into_iter().map(|(_, v)| v).collect();
        assert_eq!(items.len(), 3);
        let (seq, _) = verify_chain(0, &[], &items).expect("chain valid");
        assert_eq!(seq, 3);
        assert_eq!(s.ack(2).unwrap(), 2);
        assert_eq!(s.stats().items, 1);
        // detect tampering: modify the middle element
        let mut bad = items.clone();
        let last = bad[1].len() - 1;
        bad[1][last] ^= 1;
        assert!(verify_chain(0, &[], &bad).is_err());
    }

    #[test]
    fn cap_limited_by_free_disk() {
        assert_eq!(effective_cap(128 << 20, None, 0), 128 << 20);
        assert_eq!(effective_cap(128 << 20, Some(100 << 30), 0), 128 << 20);
        // 1 GiB free + 0 own → 51 MiB (5 %)
        assert_eq!(effective_cap(128 << 20, Some(1 << 30), 0) >> 20, 51);
        // own bytes count as free: (900 + 100) MiB / 20 = 50 MiB
        assert_eq!(effective_cap(128 << 20, Some(900 << 20), 100 << 20) >> 20, 50);
        // almost full: lower bound
        assert_eq!(effective_cap(128 << 20, Some(1 << 20), 0), DISK_FLOOR);
    }

    #[test]
    fn body_kind_without_decoding() {
        let raw = |b: Body| Envelope { seq: 300, prev_hash: vec![7; 32], ts_ns: -5, body: Some(b) }.encode_to_vec();
        assert_eq!(body_tag(&raw(file(1))), Some(10));
        assert_eq!(body_tag(&raw(login("203.0.113.1"))), Some(15));
        assert!(!important(&raw(file(1))));
        assert!(important(&raw(login("203.0.113.1"))));
        assert!(important(&raw(body("start"))));
    }

    #[test]
    fn hard_limit_drops_oldest_unimportant_first() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("spool.redb").to_string_lossy().into_owned();
        let s = Spool::open_limited(&p, 1 << 20, 64 * 1024).unwrap();
        s.push(1, login("203.0.113.1")).unwrap();
        for i in 0..200 {
            s.push(2 + i as i64, file(i)).unwrap();
        }
        let st = s.stats();
        assert!(st.bytes <= 64 * 1024, "limit respected: {}", st.bytes);
        assert!(st.dropped_total > 100);
        let items = all(&s);
        // chain gapless from the start (nothing acknowledged) – no chain gap at the central server
        let (seq, _) = verify_chain(0, &[], &items).expect("chain valid");
        assert_eq!(seq, s.stats().last_seq);
        assert_eq!(items.len() as u64, s.stats().items);
        let envs: Vec<Envelope> = items.iter().map(|r| Envelope::decode(r.as_slice()).unwrap()).collect();
        // login (oldest message) survives, oldest file events are gone, the newest remains
        assert!(matches!(&envs[0].body, Some(Body::Login(_))));
        let paths: Vec<&str> = envs.iter().filter_map(|e| if let Some(Body::File(f)) = &e.body { Some(f.path.as_str()) } else { None }).collect();
        assert!(!paths.iter().any(|p| p.starts_with("/var/www/0/")));
        assert!(paths.last().unwrap().starts_with("/var/www/199/"));
        // note(s) with count; sum = total discarded
        let marks: Vec<u64> = envs
            .iter()
            .filter_map(|e| match &e.body {
                Some(Body::Lifecycle(l)) if l.kind == "spool_dropped" => {
                    l.detail.split(' ').find_map(|kv| kv.strip_prefix("dropped=")).and_then(|v| v.parse().ok())
                }
                _ => None,
            })
            .collect();
        assert!(!marks.is_empty());
        assert_eq!(marks.iter().sum::<u64>(), st.dropped_total);
        // still gapless after a restart
        drop(s);
        let s = Spool::open_limited(&p, 1 << 20, 64 * 1024).unwrap();
        s.push(999, body("start")).unwrap();
        verify_chain(0, &[], &all(&s)).expect("chain valid after restart");
    }

    #[test]
    fn important_dropped_only_when_needed_and_inflight_untouched() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("spool.redb").to_string_lossy().into_owned();
        let s = Spool::open_limited(&p, 1 << 20, 64 * 1024).unwrap();
        for i in 0..5 {
            s.push(i, file(i as usize)).unwrap();
        }
        // the sender has read the first 5, response pending
        let sent = s.peek(5, 1 << 20).unwrap();
        // only important messages left → they must give way (oldest first)
        for i in 0..400 {
            s.push(10 + i, Body::Login(LoginEvent { service: "ssh".into(), user: format!("u{i}-{}", "y".repeat(400)), ip: "198.51.100.1".into(), ..Default::default() }))
                .unwrap();
        }
        let now = s.peek(usize::MAX, usize::MAX).unwrap();
        // the 5 in flight are unchanged (same seq, same bytes)
        assert_eq!(&now[..5], &sent[..]);
        let items: Vec<Vec<u8>> = now.into_iter().map(|(_, v)| v).collect();
        verify_chain(0, &[], &items).expect("chain valid");
        assert!(s.stats().bytes <= 64 * 1024 + 8 * 1024);
        // the central server acknowledges the 5 → afterwards the beginning may be discarded too
        s.ack(5).unwrap();
        assert!(s.stats().dropped_total > 0);
    }

    #[test]
    fn damaged_spool_is_moved_aside_and_the_chain_continues_high() {
        for how in ["truncated", "random", "short"] {
            let d = tempfile::tempdir().unwrap();
            let p = d.path().join("spool.redb").to_string_lossy().into_owned();
            {
                let s = Spool::open(&p, 1 << 20).unwrap();
                for i in 0..300 {
                    s.push(i, file(i as usize)).unwrap();
                }
                s.sync().unwrap();
            }
            match how {
                "truncated" => std::fs::OpenOptions::new().write(true).open(&p).unwrap().set_len(3000).unwrap(),
                "short" => std::fs::OpenOptions::new().write(true).open(&p).unwrap().set_len(100).unwrap(),
                _ => std::fs::write(&p, (0..50_000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect::<Vec<u8>>()).unwrap(),
            }
            let (s, healed) = Spool::open_healing(&p, 1 << 20, DEFAULT_HARD_MAX).unwrap_or_else(|e| panic!("{how}: {e:#}"));
            let h = healed.unwrap_or_else(|| panic!("{how}: not detected"));
            assert!(h.kept_as.is_some_and(|k| k.exists()), "{how}: kept");
            // marker for the central server, then normal operation
            s.push(1, body("x")).unwrap();
            let envs: Vec<Envelope> = all(&s).iter().map(|r| Envelope::decode(r.as_slice()).unwrap()).collect();
            assert_eq!(envs.len(), 2, "{how}");
            assert!(envs[0].seq > 1_000_000_000, "{how}: seq must lie above anything the central server has (it skips smaller ones)");
            assert!(matches!(&envs[0].body, Some(Body::Lifecycle(l)) if l.kind == "spool_dropped" && l.detail.contains("corrupt_spool")), "{how}");
            assert_eq!(envs[1].seq, envs[0].seq + 1);
            verify_chain(envs[0].seq - 1, &[], &all(&s)).unwrap_or_else(|e| panic!("{how}: {e}"));
            // survives a restart with the same numbers
            let last = s.stats().last_seq;
            drop(s);
            let s = Spool::open(&p, 1 << 20).unwrap();
            assert_eq!(s.stats().last_seq, last, "{how}");
        }
    }

    #[test]
    fn spool_is_reopened_after_a_storage_failure() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("spool.redb").to_string_lossy().into_owned();
        let s = Spool::open(&p, 1 << 20).unwrap();
        for i in 0..5 {
            s.push(i, file(i as usize)).unwrap();
        }
        s.sync().unwrap();
        let before = all(&s);
        // as after "Previous I/O error occurred": flagged broken
        s.broken.store(true, std::sync::atomic::Ordering::Relaxed);
        s.push(9, body("after")).unwrap(); // reopens first, then enqueues
        assert!(!s.broken.load(std::sync::atomic::Ordering::Relaxed));
        let now = all(&s);
        assert_eq!(&now[..5], &before[..], "content kept");
        assert_eq!(now.len(), 6);
        verify_chain(0, &[], &now).expect("chain valid");
        // the 30 s spacing: a second flag is not acted on immediately
        s.broken.store(true, std::sync::atomic::Ordering::Relaxed);
        s.push(10, body("x")).unwrap();
        assert!(s.broken.load(std::sync::atomic::Ordering::Relaxed), "second attempt waits");
    }

    #[test]
    fn hard_limit_keeps_the_file_small_under_a_long_backlog() {
        let _serial = STATICS.lock().unwrap_or_else(|e| e.into_inner()); // compaction state is process-wide (review N9)
        // F3: central server unreachable for days – neither the item bytes nor the file grow without bound
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("spool.redb").to_string_lossy().into_owned();
        let limit = std::env::var("SPOOL_TEST_MB").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(2) * 1024 * 1024;
        let s = Spool::open_limited(&p, 1 << 20, limit).unwrap();
        for i in 0..(limit / 100) as i64 {
            s.push(i, if i % 50 == 0 { login("203.0.113.9") } else { file(i as usize) }).unwrap();
            if i % 200 == 0 {
                s.sync().unwrap(); // the sender thread does this at least once per loop (≤ 60 s)
            }
        }
        let st = s.stats();
        assert!(st.bytes <= limit, "bytes {} > {limit}", st.bytes);
        assert!(st.dropped_total > 1_000, "{}", st.dropped_total);
        let len = std::fs::metadata(&p).unwrap().len();
        eprintln!("spool file {len} B for limit {limit} B, items {}", st.items);
        assert!(len < FILE_FACTOR_MAX * limit + FILE_FIXED_MAX, "file {len} B = {} x the limit", len / limit);
        // the important ones (logins) are still there
        let logins = all(&s).iter().filter(|r| matches!(Envelope::decode(r.as_slice()).unwrap().body, Some(Body::Login(_)))).count();
        assert!(logins > 100, "{logins}");
        // restart: a bloated file (> COMPACT_MIN, far larger than its content) is compacted, content and chain stay
        let before = all(&s);
        drop(s);
        let s = Spool::open_limited(&p, 1 << 20, limit).unwrap();
        let len2 = std::fs::metadata(&p).unwrap().len();
        eprintln!("after restart: file {len2} B (before {len} B)");
        assert_eq!(all(&s), before, "content unchanged by compaction");
        if len > COMPACT_MIN * 2 {
            assert!(len2 < len * 6 / 10, "compacted: {len2} vs {len}");
        }
        s.push(1, body("x")).unwrap();
    }

    fn damage_spool(p: &str) {
        std::fs::write(p, (0..50_000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect::<Vec<u8>>()).unwrap();
    }

    fn make_spool(p: &str, n: usize) -> u64 {
        let s = Spool::open(p, 1 << 20).unwrap();
        for i in 0..n {
            s.push(i as i64, file(i)).unwrap();
        }
        s.sync().unwrap();
        s.stats().last_seq
    }

    fn first_seq(s: &Spool) -> u64 {
        Envelope::decode(all(s)[0].as_slice()).unwrap().seq
    }

    fn corrupt_copies(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().contains(".corrupt-")).count()
    }

    #[test]
    fn reseed_floor_is_never_below_what_is_known() {
        let now = 1_780_000_000u64;
        // no side file: the clock
        assert_eq!(reseed_floor(now, 0), now);
        // clock far behind (no RTC, wrong time at boot): the known high-water mark wins
        assert_eq!(reseed_floor(1000, 5_000_000_000), 5_000_000_000 + RESEED_RESERVE);
        // more than one message per second since the last healing
        assert_eq!(reseed_floor(now, now + 50_000), now + 50_000 + RESEED_RESERVE);
        // no overflow, never above the ceiling (the central server stores seq as i64)
        assert_eq!(reseed_floor(now, u64::MAX), SEQ_CEILING);
        assert_eq!(reseed_floor(u64::MAX, 0), SEQ_CEILING);
        assert!(SEQ_CEILING < i64::MAX as u64);
    }

    #[test]
    fn two_healings_in_a_row_stay_above_the_first_chain_even_with_a_high_rate_and_a_reset_clock() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("spool.redb").to_string_lossy().into_owned();
        make_spool(&p, 50);
        damage_spool(&p);
        let (s, h) = Spool::open_healing(&p, 1 << 20, DEFAULT_HARD_MAX).unwrap();
        assert!(h.is_some());
        let first1 = first_seq(&s);
        assert!(first1 > 1_000_000_000);
        // far more than one message per second afterwards (the central server has all of them), the side file lags behind
        for i in 0..4000 {
            s.push(i, body("m")).unwrap();
        }
        s.sync().unwrap();
        let central_last = s.stats().last_seq;
        assert!(central_last > first1 + 3000);
        drop(s);
        // the second healing happens "immediately": the clock gives (almost) the same number as before
        damage_spool(&p);
        let (s, h) = Spool::open_healing(&p, 1 << 20, DEFAULT_HARD_MAX).unwrap();
        assert!(h.is_some());
        assert!(first_seq(&s) > central_last, "second chain {} must lie above everything sent so far ({central_last})", first_seq(&s));
        assert!(first_seq(&s) >= central_last + 1, "gap, not a duplicate");
        let last2 = s.stats().last_seq;
        drop(s);
        // the clock was set back by 10 years (host without RTC) and the side file survived: still above
        std::fs::write(format!("{p}.hwm"), format!("seq={}\nacked={}\n", last2 + 777, last2)).unwrap();
        damage_spool(&p);
        // flap protection allows three per hour: pretend the earlier copies are old
        for e in std::fs::read_dir(d.path()).unwrap().flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.contains(".corrupt-") {
                std::fs::remove_file(e.path()).unwrap();
            }
        }
        let (s, _) = Spool::open_healing(&p, 1 << 20, DEFAULT_HARD_MAX).unwrap();
        assert!(first_seq(&s) >= last2 + 777 + RESEED_RESERVE);
        // an unreadable/missing side file falls back to the clock only
        drop(s);
        std::fs::remove_file(format!("{p}.hwm")).unwrap();
        assert_eq!(read_hwm(&p), 0);
    }

    #[test]
    fn healing_continues_after_a_failing_second_step() {
        // H1: first the damaged file is moved aside, then creating the new one fails (disk full) - the retry must still
        // continue high, not at 1
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("spool.redb").to_string_lossy().into_owned();
        let old_last = make_spool(&p, 200);
        damage_spool(&p);
        let mut calls = 0;
        let r = Spool::open_healing_with(&p, || {
            calls += 1;
            if calls >= 2 {
                anyhow::bail!("No space left on device (os error 28)");
            }
            Spool::open_limited(&p, 1 << 20, DEFAULT_HARD_MAX)
        });
        assert!(r.is_err(), "second step failed");
        assert_eq!(calls, 2);
        assert!(std::path::Path::new(&format!("{p}.reseed")).exists(), "durable marker");
        assert!(!std::path::Path::new(&p).exists(), "moved aside, new file not created");
        // the retry (retry_open calls open_healing again): the file does not exist, the marker is there
        let (s, healed) = Spool::open_healing(&p, 1 << 20, DEFAULT_HARD_MAX).unwrap();
        assert!(healed.is_none(), "nothing damaged this time - which is exactly the case that used to start at seq 1");
        let envs: Vec<Envelope> = all(&s).iter().map(|r| Envelope::decode(r.as_slice()).unwrap()).collect();
        assert_eq!(envs.len(), 1);
        assert!(envs[0].seq > 1_000_000_000 && envs[0].seq > old_last, "seq {}", envs[0].seq);
        assert!(matches!(&envs[0].body, Some(Body::Lifecycle(l)) if l.kind == "spool_dropped" && l.detail.contains("corrupt_spool") && l.detail.contains("bytes=50000")));
        assert!(!std::path::Path::new(&format!("{p}.reseed")).exists(), "marker removed after the reseed");
        assert_eq!(corrupt_copies(d.path()), 1);
        // a further start does not repeat anything
        let last = s.stats().last_seq;
        drop(s);
        let (s, healed) = Spool::open_healing(&p, 1 << 20, DEFAULT_HARD_MAX).unwrap();
        assert!(healed.is_none());
        assert_eq!(s.stats().last_seq, last);
        assert_eq!(all(&s).len(), 1);
    }

    #[test]
    fn a_stale_marker_does_not_disturb_a_live_spool() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("spool.redb").to_string_lossy().into_owned();
        let last = make_spool(&p, 20);
        std::fs::write(format!("{p}.reseed"), "floor=9999999999\nsize=5\n").unwrap();
        let (s, healed) = Spool::open_healing(&p, 1 << 20, DEFAULT_HARD_MAX).unwrap();
        assert!(healed.is_none());
        assert_eq!(s.stats().last_seq, last, "chain untouched");
        assert_eq!(all(&s).len(), 20);
        assert!(!std::path::Path::new(&format!("{p}.reseed")).exists());
    }

    /// child of `healing_survives_the_end_of_the_process`: the second step never happens (the process dies)
    #[test]
    fn abort_child() {
        let Ok(dir) = std::env::var("TYROSD_TEST_ABORT_DIR") else { return };
        let p = format!("{dir}/spool.redb");
        let mut calls = 0;
        let _ = Spool::open_healing_with(&p, || {
            calls += 1;
            if calls >= 2 {
                std::process::abort();
            }
            Spool::open_limited(&p, 1 << 20, DEFAULT_HARD_MAX)
        });
        unreachable!("the process must have ended");
    }

    #[test]
    fn healing_survives_the_end_of_the_process() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("spool.redb").to_string_lossy().into_owned();
        let old_last = make_spool(&p, 100);
        damage_spool(&p);
        let st = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "spool::tests::abort_child", "--test-threads=1"])
            .env("TYROSD_TEST_ABORT_DIR", d.path())
            .stderr(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(!st.success(), "child was aborted between the steps");
        assert!(std::path::Path::new(&format!("{p}.reseed")).exists());
        assert!(!std::path::Path::new(&p).exists());
        let (s, healed) = Spool::open_healing(&p, 1 << 20, DEFAULT_HARD_MAX).unwrap();
        assert!(healed.is_none());
        assert!(first_seq(&s) > 1_000_000_000 && first_seq(&s) > old_last);
        assert!(!std::path::Path::new(&format!("{p}.reseed")).exists());
    }

    #[test]
    fn soft_limit_is_at_most_three_quarters_of_the_hard_limit() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("spool.redb").to_string_lossy().into_owned();
        // the old defaults: soft 200 MB above hard 128 MB
        let s = Spool::open_limited(&p, 200 << 20, 128 << 20).unwrap();
        assert_eq!(s.max_bytes, 96 << 20);
        assert_eq!(s.hard_max, 128 << 20);
        drop(s);
        // a smaller configured soft limit stays
        let s = Spool::open_limited(&p, 10 << 20, 128 << 20).unwrap();
        assert_eq!(s.max_bytes, 10 << 20);
        assert_eq!(DEFAULT_HARD_MAX, 128 << 20);
        assert_eq!(crate::config::default_spool_max_mb(), 128);
    }

    /// churn, then acknowledge everything: a large file with almost no content
    fn bloated(p: &str, limit: u64) -> u64 {
        let s = Spool::open_limited(p, 1 << 20, limit).unwrap();
        for i in 0..6000 {
            s.push(i, file(i as usize)).unwrap();
            if i % 200 == 0 {
                s.sync().unwrap();
            }
        }
        let last = s.stats().last_seq;
        s.ack(last).unwrap();
        s.push(1, body("tail")).unwrap();
        s.sync().unwrap();
        s.stats().last_seq
    }

    #[test]
    fn compaction_runs_in_the_standard_test_and_its_failure_is_not_damage() {
        // COMPACT_FAILED and TEST_COMPACT_PANIC are process-wide: tests that use them run one after the other (review N9)
        let _serial = STATICS.lock().unwrap_or_else(|e| e.into_inner());
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("spool.redb").to_string_lossy().into_owned();
        let last = bloated(&p, 4 << 20);
        let len = std::fs::metadata(&p).unwrap().len();
        assert!(len > 1 << 20, "file grew: {len}");
        let s = Spool::open_with(&p, 1 << 20, 4 << 20, 256 * 1024).unwrap();
        let len2 = std::fs::metadata(&p).unwrap().len();
        eprintln!("compaction: {len} B -> {len2} B");
        assert!(len2 * 2 < len, "compacted: {len2} vs {len}");
        assert_eq!(s.stats().last_seq, last, "chain kept");
        assert_eq!(all(&s).len(), 1);
        drop(s);

        // M4: a panic inside the compaction is not damage - the healthy spool is neither moved aside nor reseeded
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("spool.redb").to_string_lossy().into_owned();
        let last = bloated(&p, 4 << 20);
        let len = std::fs::metadata(&p).unwrap().len();
        TEST_COMPACT_PANIC.store(true, std::sync::atomic::Ordering::Relaxed);
        let (s, healed) = Spool::open_healing_with(&p, || Spool::open_with(&p, 1 << 20, 4 << 20, 256 * 1024)).unwrap();
        assert!(healed.is_none(), "a panic in the compaction is not a damaged file");
        assert_eq!(corrupt_copies(d.path()), 0, "nothing moved aside");
        assert!(!std::path::Path::new(&format!("{p}.reseed")).exists());
        assert_eq!(s.stats().last_seq, last, "same chain, no reseed");
        assert!(std::fs::metadata(&p).unwrap().len() <= len + (1 << 20), "file as it was");
        assert!(COMPACT_FAILED.load(std::sync::atomic::Ordering::Relaxed), "no further attempts in this process");
        // and the spool is fully usable
        s.push(2, body("after")).unwrap();
        assert_eq!(s.stats().last_seq, last + 1);
        COMPACT_FAILED.store(false, std::sync::atomic::Ordering::Relaxed);
    }

    fn lifecycles(s: &Spool) -> Vec<(u64, String, String)> {
        all(s)
            .iter()
            .filter_map(|r| {
                let e = Envelope::decode(r.as_slice()).unwrap();
                match e.body {
                    Some(Body::Lifecycle(l)) => Some((e.seq, l.kind, l.detail)),
                    _ => None,
                }
            })
            .collect()
    }

    #[test]
    fn a_vanished_spool_file_continues_above_the_known_chain() {
        // review N4: file gone without damage (rm, lost journal), side file `.hwm` still there
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("spool.redb").to_string_lossy().into_owned();
        let old_last = make_spool(&p, 50);
        assert!(read_hwm(&p) >= old_last, "side file knows the chain");
        std::fs::remove_file(&p).unwrap();
        let (s, healed) = Spool::open_healing(&p, 1 << 20, DEFAULT_HARD_MAX).unwrap();
        assert!(healed.is_none(), "not damage");
        let l = lifecycles(&s);
        assert_eq!(l.len(), 1, "{l:?}");
        assert_eq!(l[0].1, "spool_dropped");
        assert!(l[0].2.contains("reason=missing_spool"), "{}", l[0].2);
        assert!(l[0].0 > old_last + RESEED_RESERVE / 2 && l[0].0 > 1_000_000_000, "seq {} above {old_last}", l[0].0);
        assert!(read_hwm(&p) >= l[0].0, "side file updated");
        // the next start repeats nothing
        let last = s.stats().last_seq;
        drop(s);
        let (s, _) = Spool::open_healing(&p, 1 << 20, DEFAULT_HARD_MAX).unwrap();
        assert_eq!(s.stats().last_seq, last);
        assert_eq!(lifecycles(&s).len(), 1);
        drop(s);
        // a really new spool (no side file) is no reseed
        let d2 = tempfile::tempdir().unwrap();
        let p2 = d2.path().join("spool.redb").to_string_lossy().into_owned();
        let (s, _) = Spool::open_healing(&p2, 1 << 20, DEFAULT_HARD_MAX).unwrap();
        assert_eq!(s.stats().last_seq, 0);
        assert!(all(&s).is_empty());
        assert_eq!(s.push(1, body("start")).unwrap(), 1);
        // a spool that was used and fully acknowledged keeps its chain (seq stays in the file): no reseed
        s.ack(1).unwrap();
        drop(s);
        let (s, _) = Spool::open_healing(&p2, 1 << 20, DEFAULT_HARD_MAX).unwrap();
        assert_eq!(s.stats().last_seq, 1);
        assert!(all(&s).is_empty());
    }

    #[test]
    fn side_file_is_written_by_seq_distance_and_at_the_end() {
        // review N3
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("spool.redb").to_string_lossy().into_owned();
        let mut s = Spool::open(&p, 1 << 20).unwrap();
        s.hwm_step = 10;
        s.push(1, body("a")).unwrap();
        s.sync().unwrap(); // first write
        assert_eq!(read_hwm(&p), 1);
        for i in 0..30 {
            s.push(i, body("m")).unwrap();
        }
        // within the minute and below 5 s: not yet, even though far above the step
        s.sync().unwrap();
        assert_eq!(read_hwm(&p), 1, "throttled");
        // 10 s later: written because of the distance, not the minute
        *s.hwm_at.lock().unwrap() = Instant::now().checked_sub(Duration::from_secs(10));
        s.sync().unwrap();
        assert_eq!(read_hwm(&p), 31, "written early by distance");
        // below the distance: waits for the minute ...
        s.push(1, body("m")).unwrap();
        *s.hwm_at.lock().unwrap() = Instant::now().checked_sub(Duration::from_secs(10));
        s.sync().unwrap();
        assert_eq!(read_hwm(&p), 31);
        // ... but the orderly end writes it
        s.flush_hwm();
        assert_eq!(read_hwm(&p), 32, "written at the end");
    }

    #[test]
    fn a_failing_side_file_write_is_logged_once_and_does_not_disturb() {
        // review N3: the side file path is a directory - the write fails
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("spool.redb").to_string_lossy().into_owned();
        std::fs::create_dir(format!("{p}.hwm")).unwrap();
        let s = Spool::open(&p, 1 << 20).unwrap();
        s.push(1, body("a")).unwrap();
        s.sync().unwrap();
        s.flush_hwm();
        assert!(s.hwm_err_log.lock().unwrap().is_some(), "failure noticed (logged)");
        assert_eq!(s.hwm_written.load(std::sync::atomic::Ordering::Relaxed), 0, "not counted as written");
        assert_eq!(s.push(2, body("b")).unwrap(), 2, "the spool works");
    }

    #[test]
    fn state_healed_is_not_lost_when_the_agent_ends_before_the_monitoring_is_set_up() {
        // review N1: heal, note, then the process dies (here: everything is dropped) - the next start still reports it
        let d = tempfile::tempdir().unwrap();
        let sp = d.path().join("state.redb").to_string_lossy().into_owned();
        {
            let st = tyrosd_core::state::State::open(&sp, 4, 1 << 20).unwrap();
            st.put("/a", tyrosd_core::state::Entry { hash: [1; 32], stored: None, meta: Default::default() });
            st.flush(true).unwrap();
        }
        std::fs::write(&sp, vec![0u8; 20_000]).unwrap();
        let (_st, h) = tyrosd_core::heal::open_healing_hook(
            &sp,
            "state file",
            |r| tyrosd_core::heal::note_state_healing(&sp, r),
            || tyrosd_core::state::State::open(&sp, 4, 1 << 20),
        )
        .unwrap();
        let h = h.expect("healed");
        tyrosd_core::heal::note_state_healed(&sp, &h);
        drop(_st);
        // --- "killed" here: nothing was sent. Next start: the state file is fresh and complete-less, but the note is there
        let (_st, h2) = tyrosd_core::heal::open_healing(&sp, "state file", || tyrosd_core::state::State::open(&sp, 4, 1 << 20)).unwrap();
        assert!(h2.is_none(), "this time the file looks fine: only the note tells");
        let h = tyrosd_core::heal::read_healed_marker(&sp).expect("note survives");
        let spool_path = d.path().join("spool.redb").to_string_lossy().into_owned();
        let s = Spool::open(&spool_path, 1 << 20).unwrap();
        s.push_state_healed(&h).unwrap();
        tyrosd_core::heal::clear_healed_marker(&sp);
        drop(s);
        // durable: a new open of the spool has the message
        let s = Spool::open(&spool_path, 1 << 20).unwrap();
        let l = lifecycles(&s);
        assert!(l.iter().any(|x| x.1 == "state_healed" && x.2.contains("baseline=rebuilt") && x.2.contains("size=20000") && x.2.contains("old_file=kept")), "{l:?}");
        assert!(tyrosd_core::heal::read_healed_marker(&sp).is_none(), "note removed after reporting");
    }

    /// Real ENOSPC: runs only when `TYROSD_TEST_SMALLFS` points to a directory on a small file system (container:
    /// `--tmpfs /small:size=24m`), see protocol stabilitaet-fix.md.
    #[test]
    #[ignore = "needs a small file system: TYROSD_TEST_SMALLFS=<dir> cargo test -p tyrosd-transport -- --ignored real_disk_full"]
    fn real_disk_full_on_a_small_filesystem() {
        // an ignored test that does nothing would look like a pass: without the directory it fails loudly
        let dir = std::env::var("TYROSD_TEST_SMALLFS").expect("set TYROSD_TEST_SMALLFS to a directory on a small file system");
        let dir = std::path::Path::new(&dir).join(format!("t{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("spool.redb").to_string_lossy().into_owned();
        let s = Spool::open_limited(&p, 1 << 20, 1 << 30).unwrap();
        // a filler that leaves nothing: the next write fails with ENOSPC
        let filler = dir.join("filler");
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&filler).unwrap();
            let chunk = vec![0u8; 4096];
            while f.write_all(&chunk).is_ok() {}
            let _ = f.sync_all();
        }
        let mut failed = 0;
        for i in 0..2000 {
            if s.push(i, file(i as usize)).is_err() {
                failed += 1;
            }
            let _ = s.sync();
        }
        assert!(failed > 0, "the disk really is full");
        assert!(s.broken.load(std::sync::atomic::Ordering::Relaxed), "storage error noticed");
        // space is back: the spool reopens by itself (after the 30 s spacing - emulate its passing)
        std::fs::remove_file(&filler).unwrap();
        *s.last_reopen.lock().unwrap() = None;
        s.push(1, body("after")).unwrap();
        assert!(!s.broken.load(std::sync::atomic::Ordering::Relaxed));
        let seq = s.stats().last_seq;
        drop(s);
        // a heal that fails for lack of space and succeeds later keeps the chain high
        damage_spool(&p);
        let filler = dir.join("filler2");
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&filler).unwrap();
            let chunk = vec![0u8; 4096];
            while f.write_all(&chunk).is_ok() {}
            let _ = f.sync_all();
        }
        let r = Spool::open_healing(&p, 1 << 20, 1 << 30);
        std::fs::remove_file(&filler).unwrap();
        let (s, _) = match r {
            Ok(v) => v,
            Err(e) => {
                eprintln!("first attempt failed as expected: {e:#}");
                Spool::open_healing(&p, 1 << 20, 1 << 30).unwrap()
            }
        };
                assert!(first_seq(&s) > seq);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
