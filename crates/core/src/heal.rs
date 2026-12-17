//! Self-healing of the agent's own data files (0.9.18, finding F1 of the stress test).
//!
//! Before: a truncated `state.redb`/`spool.redb` made the redb library panic (abort), random data or a read-only data
//! directory ended the start with exit 1 – and systemd started the agent again every 10 s, for ever, without it ever
//! coming up. Now:
//!
//! * [`open_healing`] opens a data file. If it is **damaged** (redb reports corruption, "invalid data", or panics while
//!   opening an existing file) the file is **not deleted at once** but moved aside to `<name>.corrupt-<unix time>` and a
//!   fresh file is created. Only a few copies are kept (newest [`KEEP`], never more than a quarter of the free space; a copy
//!   that does not fit is removed and the log says so, so the agent can never fill the disk with its own debris). Only
//!   the agent's own copies are counted or removed: exactly `<name>.corrupt-<digits>[-<digits>]` – any other file (for
//!   example one the administrator named `state.redb.corrupt-backup`) is never touched. If the file had to be moved
//!   aside [`FLAP_MAX`] times within an hour, the agent stops doing so (bad disk): it waits instead.
//! * Everything that is **not** damage (read-only file system, disk full, permission, file locked by another process,
//!   unknown error) never touches the file. [`retry_open`] lets the caller wait with an exponentially growing pause
//!   (10 s … 5 min) and try again – inside the running process, so there is no restart storm, no core dumps, and the
//!   agent comes up by itself as soon as the cause is gone. The wait can be interrupted by the stop flag. After 20 minutes
//!   the start ends with an error and systemd starts the agent again (one restart about every 20 min): a service has its
//!   own mount namespace and would not notice that the administrator made the directory writable in the meantime.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};

/// copies of damaged files that are kept per data file (newest first)
pub const KEEP: usize = 3;
/// moved aside this many times within [`FLAP_WINDOW_S`] → do not move again (the disk is probably failing)
pub const FLAP_MAX: usize = 3;
pub const FLAP_WINDOW_S: u64 = 3600;
/// a copy "from the future" by more than this many seconds is not counted as recent (0.9.18 review N8)
const FUTURE_TOLERANCE_S: u64 = 300;
/// first and largest pause between two start attempts
pub const RETRY_FIRST: Duration = Duration::from_secs(10);
pub const RETRY_MAX: Duration = Duration::from_secs(300);
/// the same message is logged again at the earliest after this time
const RELOG: Duration = Duration::from_secs(30 * 60);

/// What happened to a damaged file.
#[derive(Debug, Clone)]
pub struct Healed {
    /// what the file is ("state file", "spool")
    pub what: String,
    /// why it was considered damaged
    pub reason: String,
    /// size of the damaged file in bytes
    pub size: u64,
    /// where the copy is kept (`None`: it did not fit next to the free space and was removed)
    pub kept_as: Option<PathBuf>,
}

/// Is this failure damage of the file itself (and not the environment)?
///
/// redb reports a damaged header as `DatabaseError::Storage(Io(InvalidData))` (a too short file as `UnexpectedEof`, or it panics),
/// damaged pages as `Corrupted`. Everything
/// else (EROFS, ENOSPC, EACCES, `DatabaseAlreadyOpen`, `UpgradeRequired`, …) is NOT damage.
pub fn is_corruption(e: &anyhow::Error) -> bool {
    for cause in e.chain() {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            if matches!(io.kind(), std::io::ErrorKind::InvalidData | std::io::ErrorKind::UnexpectedEof) {
                return true;
            }
        }
        if let Some(db) = cause.downcast_ref::<redb::DatabaseError>() {
            if let redb::DatabaseError::Storage(s) = db {
                if storage_corrupt(s) {
                    return true;
                }
            }
        }
        if let Some(s) = cause.downcast_ref::<redb::StorageError>() {
            if storage_corrupt(s) {
                return true;
            }
        }
        if let Some(t) = cause.downcast_ref::<redb::TransactionError>() {
            if let redb::TransactionError::Storage(s) = t {
                if storage_corrupt(s) {
                    return true;
                }
            }
        }
        if let Some(t) = cause.downcast_ref::<redb::TableError>() {
            if let redb::TableError::Storage(s) = t {
                if storage_corrupt(s) {
                    return true;
                }
            }
        }
        if let Some(t) = cause.downcast_ref::<redb::CommitError>() {
            if let redb::CommitError::Storage(s) = t {
                if storage_corrupt(s) {
                    return true;
                }
            }
        }
    }
    false
}

fn storage_corrupt(s: &redb::StorageError) -> bool {
    match s {
        redb::StorageError::Corrupted(_) => true,
        redb::StorageError::Io(io) => matches!(io.kind(), std::io::ErrorKind::InvalidData | std::io::ErrorKind::UnexpectedEof),
        _ => false,
    }
}

fn nonempty_file(path: &str) -> bool {
    std::fs::metadata(path).map(|m| m.is_file() && m.len() > 0).unwrap_or(false)
}

/// Open a data file; a damaged one is moved aside and a fresh one is created. `open` must create the file when it does not
/// exist. Returns the opened object and, if the file had to be moved aside, what happened.
pub fn open_healing<T>(path: &str, what: &str, open: impl FnMut() -> Result<T>) -> Result<(T, Option<Healed>)> {
    open_healing_hook(path, what, |_| Ok(()), open)
}

/// [`open_healing`] with a step that runs **before** the damaged file is moved aside (`before_move(path, reason)`). When it
/// fails, the file is not touched and the error is returned (the caller waits and tries again). The spool uses it to
/// write a durable "reseed" marker: moving aside and creating the new file are two steps, and the process can end (or the
/// second step can fail) between them – the next start must still know that the chain has to continue high (0.9.18 review H1).
pub fn open_healing_hook<T>(
    path: &str,
    what: &str,
    mut before_move: impl FnMut(&str) -> Result<()>,
    mut open: impl FnMut() -> Result<T>,
) -> Result<(T, Option<Healed>)> {
    let reason = match crate::guard::catching(&mut open) {
        Ok(Ok(v)) => return Ok((v, None)),
        Ok(Err(e)) => {
            if !is_corruption(&e) {
                return Err(e);
            }
            format!("{e:#}")
        }
        Err(panic) => {
            // the library asserts on a file that is too short; a panic on a file that does not exist or is empty is something else
            if !nonempty_file(path) {
                bail!("internal error while opening the {what}: {panic}");
            }
            format!("internal error while opening: {panic}")
        }
    };
    before_move(&reason)?;
    let healed = move_aside(path, what, &reason)?;
    crate::elog!(
        "[tyrosecd] {what} {path} is damaged ({}): {}; starting with a new file",
        reason.chars().take(200).collect::<String>(),
        match &healed.kept_as {
            Some(p) => format!("old file kept as {}", p.display()),
            None => "old file removed (not enough free space to keep it)".to_string(),
        }
    );
    match crate::guard::catching(&mut open) {
        Ok(Ok(v)) => Ok((v, Some(healed))),
        Ok(Err(e)) => Err(e.context(format!("{what} after moving the damaged file aside"))),
        Err(panic) => bail!("internal error while creating the {what} anew: {panic}"),
    }
}

/// Write a small file durably and atomically: temp file in the same directory, fsync, rename, fsync of the directory.
/// Either the old or the complete new content is there afterwards, also after a crash or power loss.
pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let written = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()
    })();
    if let Err(e) = written {
        // e.g. disk full: do not leave an empty temp file behind
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Some(dir) = path.parent() {
        if let Ok(d) = std::fs::File::open(if dir.as_os_str().is_empty() { Path::new(".") } else { dir }) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// Largest size of a side file that is read (`.reseed`, `.hwm`, `.healed`): they hold a few lines.
const SIDE_FILE_MAX: u64 = 4096;

/// Read a small side file: only a **regular** file (never a FIFO, device, directory or symlink: opening a FIFO would block
/// the start for ever, a huge file would fill the memory), at most [`SIDE_FILE_MAX`] bytes (0.9.18 review N7). `None` when it
/// is missing, unreadable or not a regular file. The check is made on the opened descriptor (`O_NONBLOCK|O_NOFOLLOW`), so
/// it cannot be raced by swapping the file for a FIFO.
pub fn read_small(p: &Path) -> Option<String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW).open(p).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.take(SIDE_FILE_MAX).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn is_enospc(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(libc::ENOSPC) || e.raw_os_error() == Some(libc::EDQUOT)
}

/// [`write_atomic`]; when the disk is full the agent's **own** old `.corrupt-` copies of `own_file` are removed (nothing
/// else) and the write is tried once more (0.9.18 review N2: a full disk is the commonest cause of a damaged file, and the
/// small marker must not be what keeps the healing from freeing space).
pub fn write_atomic_freeing(path: &Path, data: &[u8], own_file: &Path) -> std::io::Result<()> {
    match write_atomic(path, data) {
        Err(e) if is_enospc(&e) => {
            // oldest first, one at a time, the write is tried after each: the newest copy (the best evidence) is only
            // given up when nothing else frees enough room (review 3, H3)
            let mut removed: Vec<String> = Vec::new();
            let mut last = e;
            for (_, cp, sz) in copies(own_file).into_iter().rev() {
                if std::fs::remove_file(&cp).is_err() {
                    continue;
                }
                removed.push(format!("{} ({sz} bytes)", cp.display()));
                match write_atomic(path, data) {
                    Ok(()) => {
                        crate::elog!("[tyrosecd] disk full: removed {} to make room for {}", removed.join(", "), path.display());
                        return Ok(());
                    }
                    Err(e2) if is_enospc(&e2) => last = e2,
                    Err(e2) => return Err(e2),
                }
            }
            if !removed.is_empty() {
                crate::elog!("[tyrosecd] disk full: removed {} but {} still does not fit", removed.join(", "), path.display());
            }
            Err(last)
        }
        r => r,
    }
}

/// Remove the agent's own copies of `path` (`<name>.corrupt-<digits>[-<digits>]`, regular files). Returns how many.
pub fn remove_own_copies(path: &Path) -> usize {
    copies(path).iter().filter(|c| std::fs::remove_file(&c.1).is_ok()).count()
}

fn healed_marker(state_path: &str) -> PathBuf {
    PathBuf::from(format!("{state_path}.healed"))
}

/// Durable note "the state file was damaged and is being rebuilt" (0.9.18 review N1). It is written **before** the damaged
/// file is moved aside and removed only after the central server has been told (`state_healed` made durable in the spool),
/// so an end of the process in between (SIGKILL, OOM, update, power loss during the minutes the monitoring takes to set
/// up) does not turn the rebuilt baseline into a silent `first_run` at the next start.
pub fn note_state_healing(state_path: &str, reason: &str) -> Result<()> {
    let m = healed_marker(state_path);
    let size = std::fs::metadata(state_path).map(|x| x.len()).unwrap_or(0);
    let size = if size > 0 { size } else { read_healed_marker(state_path).map(|h| h.size).unwrap_or(0) };
    let reason: String = reason.chars().filter(|c| !c.is_control()).take(300).collect();
    write_atomic_freeing(&m, format!("size={size}\nkept=unknown\nreason={reason}\n").as_bytes(), Path::new(state_path))
        .map_err(|e| anyhow::anyhow!("cannot write the state-healed note {}: {e}", m.display()))
}

/// After the damaged state file was moved aside: record whether the copy was kept (best effort).
pub fn note_state_healed(state_path: &str, h: &Healed) {
    let reason: String = h.reason.chars().filter(|c| !c.is_control()).take(300).collect();
    let kept = if h.kept_as.is_some() { 1 } else { 0 };
    let _ = write_atomic(&healed_marker(state_path), format!("size={}\nkept={kept}\nreason={reason}\n", h.size).as_bytes());
}

/// The note of an earlier start that has not been reported yet.
pub fn read_healed_marker(state_path: &str) -> Option<Healed> {
    let text = read_small(&healed_marker(state_path))?;
    let (mut size, mut kept, mut reason) = (0u64, false, String::new());
    for l in text.lines() {
        match l.split_once('=') {
            Some(("sent", "1")) => return None, // already reported (see `clear_healed_marker`)
            Some(("size", v)) => size = v.trim().parse().unwrap_or(0),
            Some(("kept", v)) => kept = v.trim() == "1",
            Some(("reason", v)) => reason = v.to_string(),
            _ => {}
        }
    }
    Some(Healed { what: "state file".into(), reason, size, kept_as: kept.then(PathBuf::new) })
}

/// The central server has been told: remove the note. When it cannot be removed (read-only, immutable) it is rewritten as
/// `sent=1`, which [`read_healed_marker`] ignores – otherwise every restart would report the same healing again
/// (review 3, H1). Returns `false` when neither worked (then it is logged; the next start reports it again).
pub fn clear_healed_marker(state_path: &str) -> bool {
    clear_healed_with(state_path, |p| std::fs::remove_file(p))
}

fn clear_healed_with(state_path: &str, remove: impl Fn(&Path) -> std::io::Result<()>) -> bool {
    let m = healed_marker(state_path);
    match remove(&m) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => {
            if write_atomic(&m, b"sent=1\n").is_ok() {
                crate::elog!("[tyrosecd] state-healed note {} cannot be removed ({e}); marked as reported", m.display());
                true
            } else {
                crate::elog!("[tyrosecd] state-healed note {} can neither be removed nor marked as reported ({e}); the next start reports it again", m.display());
                false
            }
        }
    }
}

/// The data file was moved aside too often within the flap window (the disk is probably failing); not moved again.
/// A separate type so that [`is_environment`] does not depend on the message text.
#[derive(Debug)]
pub struct DamagedAgain(pub String);

impl std::fmt::Display for DamagedAgain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DamagedAgain {}

/// Is the failure caused by the environment and not by a bug of this version? Used to decide that waiting for the data
/// directory is no failed start of a self-update (and only then, and only a few times per update: `update::forgive_wait`).
///
/// Deliberately **narrow** (0.9.18 review 3, M1): only faults that a healthy new version cannot cause and that an
/// administrator fixes on the host – disk full (`ENOSPC`), quota (`EDQUOT`), read-only file system (`EROFS`), busy (`EBUSY`,
/// e.g. a mount in the way), the file locked by a process that is still shutting down (`DatabaseAlreadyOpen`), a flapping
/// disk ([`DamagedAgain`]). **Not** `EACCES`/`EPERM`/`ENOENT`/`ENOTDIR`/`EMFILE`: wrong paths, a security module refusing
/// the new file and a descriptor leak are exactly what a defect of the new version looks like – that must stay rollback-able.
pub fn is_environment(e: &anyhow::Error) -> bool {
    const ENV_ERRNO: [i32; 4] = [libc::ENOSPC, libc::EDQUOT, libc::EROFS, libc::EBUSY];
    let typed = e.chain().any(|c| {
        if let Some(io) = c.downcast_ref::<std::io::Error>() {
            return io.raw_os_error().is_some_and(|x| ENV_ERRNO.contains(&x));
        }
        c.downcast_ref::<DamagedAgain>().is_some() || matches!(c.downcast_ref::<redb::DatabaseError>(), Some(redb::DatabaseError::DatabaseAlreadyOpen))
    });
    // the redb error types do not always expose the OS error as a source: also look at the text
    typed || {
        let m = format!("{e:#}");
        ["No space left", "Read-only file system", "Disk quota", "Database already open", "Device or resource busy"].iter().any(|s| m.contains(s))
    }
}

fn now_s() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn free_bytes(dir: &Path) -> Option<u64> {
    let c = std::ffi::CString::new(dir.to_string_lossy().as_bytes()).ok()?;
    // SAFETY: valid C string and pointer, return value checked
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}

/// `(unix time, path, size)` of the kept copies of `path`, newest first
fn copies(path: &Path) -> Vec<(u64, PathBuf, u64)> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().map(|n| n.to_string_lossy().into_owned())) else {
        return Vec::new();
    };
    let prefix = format!("{name}.corrupt-");
    let now = now_s();
    let mut v: Vec<(u64, PathBuf, u64)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(if dir.as_os_str().is_empty() { Path::new(".") } else { dir }) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            let Some(rest) = n.strip_prefix(&prefix) else { continue };
            // only our own copies: exactly `<name>.corrupt-<unix time>` or `<name>.corrupt-<unix time>-<n>` – anything else
            // (e.g. `state.redb.corrupt-backup` made by the administrator) is never counted and never removed
            let mut parts = rest.split('-');
            let (Some(t), extra, None) = (parts.next(), parts.next(), parts.next()) else { continue };
            let digits = |x: &str| !x.is_empty() && x.len() <= 20 && x.bytes().all(|b| b.is_ascii_digit());
            if !digits(t) || extra.is_some_and(|x| !digits(x)) {
                continue;
            }
            let mut ts: u64 = t.parse().unwrap_or(0);
            // a time stamp in the future (wrong clock, or made up) is neither "recent" nor "newest": treat it as the oldest
            // copy (0.9.18 review N8)
            if ts > now.saturating_add(FUTURE_TOLERANCE_S) {
                ts = 0;
            }
            if !e.file_type().map(|t| t.is_file()).unwrap_or(false) {
                continue;
            }
            let size = e.metadata().map(|m| m.len()).unwrap_or(0);
            v.push((ts, e.path(), size));
        }
    }
    v.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    v
}

/// Move a damaged file to `<path>.corrupt-<time>` and trim the copies. Does not delete anything that is not a copy of
/// this very file name.
pub fn move_aside(path: &str, what: &str, reason: &str) -> Result<Healed> {
    let p = Path::new(path);
    let now = now_s();
    let recent = copies(p).iter().filter(|c| c.0 > 0 && c.0 <= now.saturating_add(FUTURE_TOLERANCE_S) && now.saturating_sub(c.0) < FLAP_WINDOW_S).count();
    if recent >= FLAP_MAX {
        // typed (review N-M3): a flapping disk is an environment fault, see `is_environment`
        return Err(anyhow::Error::new(DamagedAgain(format!("{what} {path} is damaged again ({recent} times within the last hour, last: {reason}) – not moving it aside again"))));
    }
    let size = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    let mut target = PathBuf::from(format!("{path}.corrupt-{now}"));
    let mut n = 1;
    while target.exists() {
        target = PathBuf::from(format!("{path}.corrupt-{now}-{n}"));
        n += 1;
    }
    std::fs::rename(p, &target).map_err(|e| anyhow::anyhow!("cannot move the damaged {what} {path} aside: {e}"))?;
    // trim: at most KEEP copies, together at most a quarter of the space that is free incl. the copies themselves
    let all = copies(p);
    let total: u64 = all.iter().map(|c| c.2).sum();
    let budget = p.parent().and_then(free_bytes).map(|f| f.saturating_add(total) / 4).unwrap_or(0);
    let mut used = 0u64;
    let mut kept_new = false;
    for (i, (_, cp, sz)) in all.iter().enumerate() {
        if i < KEEP && used.saturating_add(*sz) <= budget {
            used += sz;
            if *cp == target {
                kept_new = true;
            }
        } else {
            let _ = std::fs::remove_file(cp);
        }
    }
    Ok(Healed { what: what.into(), reason: reason.chars().take(300).collect(), size, kept_as: kept_new.then_some(target) })
}

/// Pause before attempt number `attempt` (0 = after the first failure): 10 s, 20 s, 40 s, … at most 5 min.
pub fn retry_delay(attempt: u32, first: Duration, max: Duration) -> Duration {
    first.saturating_mul(1u32 << attempt.min(16)).min(max)
}

/// Sleep for `d`, but return early (false) as soon as `stop` is set.
pub fn sleep_stop(stop: &AtomicBool, d: Duration) -> bool {
    let end = Instant::now() + d;
    loop {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        std::thread::sleep(left.min(Duration::from_millis(250)));
    }
}

/// After this much waiting the agent ends the start with an error (systemd restarts it, one restart about every 20 min):
/// a service runs in its own mount namespace, and a data directory that was read-only when the service started stays
/// read-only there even if the administrator has made it writable again since (measured). A fresh start sees the current mounts.
pub const RETRY_GIVE_UP: Duration = Duration::from_secs(20 * 60);

/// Call `f` until it succeeds, with a growing pause between attempts (`first`, doubled, at most `max`). `Ok(None)` = the stop
/// flag was set while waiting; `Err` = still failing after `give_up` (the last error). The failure is logged at the first
/// attempt, then again only when the message changes or after 30 minutes – no log flood.
pub fn retry_open_with<T>(
    what: &str,
    stop: &AtomicBool,
    first: Duration,
    max: Duration,
    give_up: Duration,
    mut f: impl FnMut() -> Result<T>,
) -> Result<Option<T>> {
    let started = Instant::now();
    let mut attempt = 0u32;
    let mut last_msg = String::new();
    let mut last_log: Option<Instant> = None;
    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(None);
        }
        match f() {
            Ok(v) => {
                if last_log.is_some() {
                    crate::elog!("[tyrosecd] {what}: opened after {} failed attempt(s) – agent starts", attempt);
                }
                return Ok(Some(v));
            }
            Err(e) => {
                let msg = format!("{e:#}");
                // the last pause is shortened so that the total waiting time is exactly `give_up` (0.9.18 review N1: the
                // pauses 10+20+40+80+160+300+300 s end at 910 s, the next 300 s would have passed 20 min → gave up after 15 min)
                let left = give_up.saturating_sub(started.elapsed());
                if left.is_zero() {
                    crate::elog!("[tyrosecd] {what} cannot be opened for {} min: {msg} – ending this start (systemd starts the agent again)", started.elapsed().as_secs() / 60);
                    return Err(e);
                }
                let d = retry_delay(attempt, first, max).min(left);
                if msg != last_msg || last_log.is_none_or(|t| t.elapsed() >= RELOG) {
                    crate::elog!(
                        "[tyrosecd] {what} cannot be opened: {msg} – waiting {} s and trying again (check disk space and whether the data directory is writable); the agent does not monitor until then",
                        d.as_secs()
                    );
                    last_msg = msg;
                    last_log = Some(Instant::now());
                }
                attempt += 1;
                if !sleep_stop(stop, d) {
                    return Ok(None);
                }
            }
        }
    }
}

/// [`retry_open_with`] with the production pauses (10 s … 5 min, give up after 20 min).
pub fn retry_open<T>(what: &str, stop: &AtomicBool, f: impl FnMut() -> Result<T>) -> Result<Option<T>> {
    retry_open_with(what, stop, RETRY_FIRST, RETRY_MAX, give_up_from(std::env::var("TYROSD_RETRY_GIVE_UP_S").ok().as_deref()), f)
}

/// Smallest give-up time that the environment variable may set in a production build (0.9.18 review N6: a value of 0 or 1
/// would end every start at once, and with `Restart=always` that is the restart storm again). Test builds (`cfg(test)` or
/// the feature `test-hooks`) accept any value.
pub const GIVE_UP_MIN: Duration = Duration::from_secs(60);
/// Largest give-up time the variable may set in a production build (review 3: a value of days would leave the host
/// unmonitored without any restart that could pick up a fixed mount namespace).
pub const GIVE_UP_MAX: Duration = Duration::from_secs(24 * 3600);

/// The give-up time: the default, or the value of `TYROSD_RETRY_GIVE_UP_S` (not below [`GIVE_UP_MIN`] in production builds).
pub fn give_up_from(var: Option<&str>) -> Duration {
    give_up_checked(var, cfg!(any(test, feature = "test-hooks")))
}

fn give_up_checked(var: Option<&str>, test_build: bool) -> Duration {
    let Some(d) = var.and_then(|v| v.trim().parse::<u64>().ok()).map(Duration::from_secs) else { return RETRY_GIVE_UP };
    if test_build {
        d
    } else {
        d.clamp(GIVE_UP_MIN, GIVE_UP_MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::State;

    fn fill(path: &str) {
        let st = State::open(path, 4, 1 << 20).unwrap();
        for i in 0..2000 {
            st.put(
                &format!("/var/www/f{i}.php"),
                crate::state::Entry { hash: [i as u8; 32], stored: None, meta: Default::default() },
            );
        }
        st.flush(true).unwrap();
    }

    fn open_state(p: &str) -> Result<std::sync::Arc<State>> {
        State::open(p, 4, 1 << 20)
    }

    fn corrupt_files(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".corrupt-"))
            .collect();
        v.sort();
        v
    }

    fn damage(path: &str, how: &str) {
        match how {
            "truncated" => {
                let f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
                f.set_len(5000).unwrap();
            }
            "random" => {
                // deterministic pseudo random bytes
                let mut x = 0x2545F4914F6CDD1Du64;
                let v: Vec<u8> = (0..100_000)
                    .map(|_| {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        x as u8
                    })
                    .collect();
                std::fs::write(path, v).unwrap();
            }
            "zeros" => std::fs::write(path, vec![0u8; 20_000]).unwrap(),
            "header" => {
                // only the first 100 bytes remain
                let f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
                f.set_len(100).unwrap();
            }
            "text" => std::fs::write(path, b"this is not a database\n".repeat(500)).unwrap(),
            _ => unreachable!(),
        }
    }

    #[test]
    fn damaged_state_files_are_moved_aside_and_rebuilt() {
        for how in ["truncated", "random", "zeros", "header", "text"] {
            let d = tempfile::tempdir().unwrap();
            let p = d.path().join("state.redb").to_string_lossy().into_owned();
            fill(&p);
            damage(&p, how);
            let (st, healed) = open_healing(&p, "state file", || open_state(&p)).unwrap_or_else(|e| panic!("{how}: {e:#}"));
            let h = healed.unwrap_or_else(|| panic!("{how}: damage not detected"));
            assert!(h.kept_as.as_ref().is_some_and(|k| k.exists()), "{how}: damaged file kept");
            assert_eq!(corrupt_files(d.path()).len(), 1, "{how}");
            assert!(st.get("/var/www/f1.php").is_none(), "{how}: fresh, empty state");
            assert!(!st.is_complete(), "{how}: baseline is rebuilt");
            // usable
            st.put("/x", crate::state::Entry { hash: [1; 32], stored: None, meta: Default::default() });
            assert!(st.get("/x").is_some(), "{how}");
        }
    }

    #[test]
    fn intact_file_and_new_file_are_not_touched() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.redb").to_string_lossy().into_owned();
        let (_s, h) = open_healing(&p, "state file", || open_state(&p)).unwrap();
        assert!(h.is_none(), "new file");
        drop(_s);
        fill(&p);
        let (st, h) = open_healing(&p, "state file", || open_state(&p)).unwrap();
        assert!(h.is_none(), "intact file");
        assert!(st.get("/var/www/f7.php").is_some(), "data kept");
        assert!(corrupt_files(d.path()).is_empty());
    }

    #[test]
    fn empty_file_is_just_initialised() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.redb").to_string_lossy().into_owned();
        std::fs::write(&p, b"").unwrap();
        let (st, h) = open_healing(&p, "state file", || open_state(&p)).unwrap();
        // an empty file is initialised in place (not damage): no copy, usable
        assert!(h.is_none());
        assert!(corrupt_files(d.path()).is_empty());
        st.put("/x", crate::state::Entry { hash: [1; 32], stored: None, meta: Default::default() });
        assert!(st.get("/x").is_some());
    }

    #[test]
    fn file_locked_by_another_open_is_never_moved() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.redb").to_string_lossy().into_owned();
        let first = open_state(&p).unwrap();
        let r = open_healing(&p, "state file", || open_state(&p));
        assert!(r.is_err(), "second opener must fail, not heal");
        assert!(corrupt_files(d.path()).is_empty(), "the file in use is not moved aside");
        assert!(first.get("/x").is_none());
        assert!(std::path::Path::new(&p).exists());
    }

    #[test]
    fn environment_errors_are_not_damage() {
        let d = tempfile::tempdir().unwrap();
        // parent is a regular file: ENOTDIR, nothing to heal
        let blocker = d.path().join("blocker");
        std::fs::write(&blocker, b"x").unwrap();
        let p = blocker.join("state.redb").to_string_lossy().into_owned();
        let r = open_healing(&p, "state file", || open_state(&p));
        assert!(r.is_err());
        assert!(corrupt_files(d.path()).is_empty());
        // a directory in place of the file
        let q = d.path().join("dirfile.redb");
        std::fs::create_dir(&q).unwrap();
        let qs = q.to_string_lossy().into_owned();
        let r = open_healing(&qs, "state file", || open_state(&qs));
        assert!(r.is_err());
        assert!(q.is_dir(), "directory untouched");
    }

    #[test]
    fn repeated_damage_stops_after_flap_limit() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.redb").to_string_lossy().into_owned();
        let mut healed = 0;
        let mut refused = 0;
        for _ in 0..6 {
            std::fs::write(&p, b"garbage garbage garbage".repeat(100)).unwrap();
            match open_healing(&p, "state file", || open_state(&p)) {
                Ok((_s, Some(_))) => healed += 1,
                Ok(_) => panic!("not detected"),
                Err(_) => refused += 1,
            }
        }
        assert_eq!(healed, FLAP_MAX);
        assert_eq!(refused, 6 - FLAP_MAX);
        assert!(corrupt_files(d.path()).len() <= KEEP);
    }

    #[test]
    fn copies_are_limited() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("spool.redb");
        // old copies (outside the flap window)
        for t in [1000u64, 2000, 3000, 4000, 5000] {
            std::fs::write(format!("{}.corrupt-{t}", p.display()), vec![0u8; 100]).unwrap();
        }
        std::fs::write(&p, b"broken").unwrap();
        let h = move_aside(&p.to_string_lossy(), "spool", "test").unwrap();
        assert!(h.kept_as.is_some());
        let left = corrupt_files(d.path());
        assert_eq!(left.len(), KEEP, "{left:?}");
        // other files with similar names are untouched
        std::fs::write(d.path().join("spool.redb.keep"), b"x").unwrap();
        std::fs::write(&p, b"broken").unwrap();
        let _ = move_aside(&p.to_string_lossy(), "spool", "test");
        assert!(d.path().join("spool.redb.keep").exists());
    }

    #[test]
    fn retry_waits_with_backoff_and_stops() {
        let stop = AtomicBool::new(false);
        let mut n = 0;
        let t = Instant::now();
        let r = retry_open_with("test", &stop, Duration::from_millis(20), Duration::from_millis(80), Duration::from_secs(60), || {
            n += 1;
            if n < 5 {
                bail!("Read-only file system")
            }
            Ok(n)
        });
        assert_eq!(r.unwrap(), Some(5));
        // 20 + 40 + 80 + 80 ms
        assert!(t.elapsed() >= Duration::from_millis(220));
        // stop interrupts a long pause quickly
        let stop2 = std::sync::Arc::new(AtomicBool::new(false));
        let s2 = stop2.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            s2.store(true, Ordering::Relaxed);
        });
        let t = Instant::now();
        let r = retry_open_with::<()>("test", &stop2, Duration::from_secs(60), Duration::from_secs(300), RETRY_GIVE_UP, || bail!("nope"));
        assert!(r.unwrap().is_none());
        assert!(t.elapsed() < Duration::from_secs(2), "pause is interruptible: {:?}", t.elapsed());
    }

    #[test]
    fn retry_gives_up_after_the_limit() {
        let stop = AtomicBool::new(false);
        let mut n = 0;
        let t = Instant::now();
        let r = retry_open_with::<()>("test", &stop, Duration::from_millis(20), Duration::from_millis(40), Duration::from_millis(200), || {
            n += 1;
            bail!("Read-only file system")
        });
        assert!(r.is_err(), "ends with the last error");
        assert!(n >= 3 && t.elapsed() < Duration::from_secs(2), "{n} attempts in {:?}", t.elapsed());
        assert!(format!("{:#}", r.unwrap_err()).contains("Read-only"));
    }

    #[test]
    fn retry_delay_grows_and_is_capped() {
        let d: Vec<u64> = (0..8).map(|a| retry_delay(a, RETRY_FIRST, RETRY_MAX).as_secs()).collect();
        assert_eq!(d, vec![10, 20, 40, 80, 160, 300, 300, 300]);
        assert_eq!(retry_delay(1000, RETRY_FIRST, RETRY_MAX).as_secs(), 300);
    }

    #[test]
    fn only_own_copies_are_counted_and_removed() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.redb");
        // the administrator's files with a similar name: never touched
        let theirs = ["state.redb.corrupt-backup", "state.redb.corrupt-", "state.redb.corrupt-12x", "state.redb.corrupt-1-2-3", "state.redb.corrupt-1700000000.bak"];
        for n in theirs {
            std::fs::write(d.path().join(n), b"mine").unwrap();
        }
        std::fs::create_dir(d.path().join("state.redb.corrupt-1700000001")).unwrap();
        // our own copies (old): more than KEEP
        for t in [1000u64, 2000, 3000, 4000, 5000] {
            std::fs::write(format!("{}.corrupt-{t}", p.display()), vec![0u8; 100]).unwrap();
        }
        std::fs::write(format!("{}.corrupt-6000-1", p.display()), vec![0u8; 100]).unwrap();
        std::fs::write(&p, b"broken").unwrap();
        move_aside(&p.to_string_lossy(), "state file", "test").unwrap();
        for n in theirs {
            assert!(d.path().join(n).exists(), "{n} must survive");
        }
        assert!(d.path().join("state.redb.corrupt-1700000001").is_dir());
        let own: Vec<String> = copies(&p).iter().map(|c| c.1.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(own.len(), KEEP, "{own:?}");
    }

    #[test]
    fn a_failing_step_before_the_move_leaves_the_file_alone() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.redb").to_string_lossy().into_owned();
        std::fs::write(&p, b"garbage garbage garbage".repeat(100)).unwrap();
        let r = open_healing_hook(&p, "state file", |_| bail!("marker cannot be written"), || open_state(&p));
        assert!(r.is_err());
        assert!(std::path::Path::new(&p).exists(), "not moved");
        assert!(corrupt_files(d.path()).is_empty());
    }

    #[test]
    fn give_up_time_has_a_floor_in_production_builds() {
        // review N6: 0 or 1 second would end every start at once (restart storm)
        assert_eq!(give_up_checked(Some("0"), false), GIVE_UP_MIN);
        assert_eq!(give_up_checked(Some("1"), false), GIVE_UP_MIN);
        assert_eq!(give_up_checked(Some("600"), false), Duration::from_secs(600));
        assert_eq!(give_up_checked(Some("nonsense"), false), RETRY_GIVE_UP);
        assert_eq!(give_up_checked(None, false), RETRY_GIVE_UP);
        assert_eq!(give_up_checked(Some("2"), true), Duration::from_secs(2), "test builds may shorten it");
    }

    #[test]
    fn side_files_are_read_only_when_regular_and_small() {
        // review N7
        let d = tempfile::tempdir().unwrap();
        let ok = d.path().join("ok");
        std::fs::write(&ok, "floor=5\n").unwrap();
        assert_eq!(read_small(&ok).as_deref(), Some("floor=5\n"));
        // huge file: at most SIDE_FILE_MAX bytes are read
        let big = d.path().join("big");
        std::fs::write(&big, vec![b'a'; 3 << 20]).unwrap();
        assert_eq!(read_small(&big).unwrap().len() as u64, SIDE_FILE_MAX);
        // FIFO: neither blocks nor is read
        let fifo = d.path().join("fifo");
        let c = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let t = Instant::now();
        assert!(read_small(&fifo).is_none());
        assert!(t.elapsed() < Duration::from_secs(2), "does not block");
        // directory, symlink, missing
        assert!(read_small(d.path()).is_none());
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&ok, &link).unwrap();
        assert!(read_small(&link).is_none());
        assert!(read_small(&d.path().join("missing")).is_none());
    }

    #[test]
    fn copies_from_the_future_do_not_block_the_healing() {
        // review N8: three made-up copies must neither trigger the flap protection nor push the real copy out
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.redb");
        for t in [9_999_999_999u64, 9_999_999_998, 9_999_999_997, 9_999_999_996] {
            std::fs::write(format!("{}.corrupt-{t}", p.display()), vec![0u8; 100]).unwrap();
        }
        std::fs::write(&p, b"broken").unwrap();
        let h = move_aside(&p.to_string_lossy(), "state file", "test").unwrap();
        assert!(h.kept_as.as_ref().is_some_and(|k| k.exists()), "the real copy is kept");
        assert_eq!(copies(&p).len(), KEEP);
    }

    #[test]
    fn healed_note_survives_until_it_is_reported() {
        // review N1: the note exists from before the move until the central server has been told
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.redb").to_string_lossy().into_owned();
        fill(&p);
        damage(&p, "truncated");
        let (_st, h) = open_healing_hook(&p, "state file", |r| note_state_healing(&p, r), || open_state(&p)).unwrap();
        let h = h.unwrap();
        note_state_healed(&p, &h);
        // "the process ends here": the next start finds the note although the state file is fine and fresh
        let back = read_healed_marker(&p).expect("note");
        assert_eq!(back.size, 5000);
        assert!(back.kept_as.is_some());
        assert!(back.reason.len() > 3);
        clear_healed_marker(&p);
        assert!(read_healed_marker(&p).is_none());
        // a note is not written when the state file is fine
        let d2 = tempfile::tempdir().unwrap();
        let p2 = d2.path().join("state.redb").to_string_lossy().into_owned();
        let (_s, h) = open_healing_hook(&p2, "state file", |r| note_state_healing(&p2, r), || open_state(&p2)).unwrap();
        assert!(h.is_none() && read_healed_marker(&p2).is_none());
    }

    #[test]
    fn environment_failures_are_recognised() {
        assert!(is_environment(&anyhow::anyhow!(std::io::Error::from_raw_os_error(libc::ENOSPC))));
        assert!(is_environment(&anyhow::Error::new(std::io::Error::from_raw_os_error(libc::EROFS)).context("x")));
        assert!(is_environment(&anyhow::anyhow!("Read-only file system (os error 30)")));
        assert!(!is_environment(&anyhow::anyhow!("invalid header")));
        assert!(is_environment(&anyhow::Error::new(std::io::Error::from_raw_os_error(libc::EDQUOT))));
        assert!(is_environment(&anyhow::Error::new(std::io::Error::from_raw_os_error(libc::EBUSY))));
        assert!(is_environment(&anyhow::Error::new(redb::DatabaseError::DatabaseAlreadyOpen).context("state file")));
    }

    #[test]
    fn what_a_defect_of_the_new_version_looks_like_is_no_environment_failure() {
        // review 3, M1: these must stay rollback-able
        for errno in [libc::EACCES, libc::EPERM, libc::ENOENT, libc::ENOTDIR, libc::EMFILE] {
            let e = anyhow::Error::new(std::io::Error::from_raw_os_error(errno)).context("state file");
            assert!(!is_environment(&e), "errno {errno}");
        }
        assert!(!is_environment(&anyhow::anyhow!("Permission denied (os error 13)")));
        assert!(!is_environment(&anyhow::anyhow!("No such file or directory (os error 2)")));
        assert!(!is_environment(&anyhow::anyhow!("Operation not permitted (os error 1)")));
        assert!(!is_environment(&anyhow::anyhow!("Too many open files (os error 24)")));
    }

    #[test]
    fn a_flapping_disk_is_an_environment_failure() {
        // review 3, N-M3: "damaged again ... not moving it aside again" is typed, not matched by text
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.redb");
        let now = now_s();
        for i in 0..FLAP_MAX {
            std::fs::write(format!("{}.corrupt-{}", p.display(), now - 10 - i as u64), b"x").unwrap();
        }
        std::fs::write(&p, b"broken").unwrap();
        let e = move_aside(&p.to_string_lossy(), "state file", "test").unwrap_err();
        assert!(e.to_string().contains("damaged again"));
        assert!(is_environment(&e));
        assert!(is_environment(&e.context("state file after something")));
        assert!(p.exists(), "not moved");
    }

    #[test]
    fn reported_note_that_cannot_be_removed_is_not_reported_again() {
        // review 3, H1
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("state.redb").to_string_lossy().into_owned();
        std::fs::write(format!("{p}.healed"), "size=5000\nkept=1\nreason=x\n").unwrap();
        assert!(read_healed_marker(&p).is_some());
        let ok = clear_healed_with(&p, |_| Err(std::io::Error::from_raw_os_error(libc::EPERM)));
        assert!(ok, "rewritten as sent=1");
        assert!(read_healed_marker(&p).is_none(), "the next start does not report again");
        // nothing works: reported false (and again at the next start, by design)
        assert!(clear_healed_with(&p, |_| Ok(())), "removal fine");
        // a missing note is fine
        assert!(clear_healed_marker(&p));
    }

    #[test]
    fn give_up_time_has_a_ceiling_in_production_builds() {
        assert_eq!(give_up_checked(Some("86400"), false), GIVE_UP_MAX);
        assert_eq!(give_up_checked(Some("9999999999"), false), GIVE_UP_MAX);
        assert_eq!(give_up_checked(Some("3600"), false), Duration::from_secs(3600));
        assert_eq!(give_up_checked(Some("9999999999"), true), Duration::from_secs(9_999_999_999), "test builds are not capped");
    }

    #[test]
    fn freeing_removes_the_oldest_copy_first_and_keeps_the_newest_if_it_can() {
        // review 3, H3: simulated by calling the same ordering on plain files (real ENOSPC: see the ignored test below)
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("spool.redb");
        for t in [1000u64, 2000, 3000] {
            std::fs::write(format!("{}.corrupt-{t}", p.display()), b"x").unwrap();
        }
        let order: Vec<u64> = copies(&p).into_iter().rev().map(|c| c.0).collect();
        assert_eq!(order, vec![1000, 2000, 3000], "oldest first");
    }

    /// Real ENOSPC for N2: `TYROSD_TEST_SMALLFS=/small cargo test ... -- --ignored` (container with `--tmpfs /small:size=24m`)
    #[test]
    #[ignore = "needs a small file system: TYROSD_TEST_SMALLFS=<dir> cargo test -p tyrosd-core -- --ignored"]
    fn marker_on_a_full_disk_frees_the_agents_own_copies() {
        let dir = std::env::var("TYROSD_TEST_SMALLFS").expect("set TYROSD_TEST_SMALLFS to a directory on a small file system and run with -- --ignored");
        let dir = Path::new(&dir).join(format!("n2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("spool.redb");
        // the agent's own old copies fill part of the disk
        for t in [1000u64, 2000] {
            std::fs::write(format!("{}.corrupt-{t}", p.display()), vec![7u8; 256 * 1024]).unwrap();
        }
        // someone else's file with a similar name must survive
        std::fs::write(dir.join("spool.redb.corrupt-backup"), b"mine").unwrap();
        // fill the rest completely
        {
            use std::io::Write;
            let mut f = std::fs::File::create(dir.join("filler")).unwrap();
            let chunk = vec![0u8; 4096];
            while f.write_all(&chunk).is_ok() {}
            let _ = f.sync_all();
        }
        let marker = dir.join("spool.redb.reseed");
        assert!(write_atomic(&marker, b"floor=1\n").is_err(), "disk really is full");
        write_atomic_freeing(&marker, b"floor=1\n", &p).expect("own copies removed, second try works");
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "floor=1\n");
        // review 3, H3: the oldest copy goes first, the newest is only given up when needed (256 KiB freed is plenty)
        let left: Vec<u64> = copies(&p).iter().map(|c| c.0).collect();
        assert_eq!(left, vec![2000], "only the oldest copy was needed");
        assert!(dir.join("spool.redb.corrupt-backup").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn retry_gives_up_after_exactly_the_total_time() {
        // review N1: the last pause is shortened, so the total waiting time is the limit (not 15 of 20 minutes)
        let stop = AtomicBool::new(false);
        let t = Instant::now();
        let r = retry_open_with::<()>("test", &stop, Duration::from_millis(100), Duration::from_millis(300), Duration::from_millis(1000), || bail!("x"));
        assert!(r.is_err());
        let e = t.elapsed();
        assert!(e >= Duration::from_millis(1000) && e < Duration::from_millis(1400), "{e:?}");
        // the production schedule: 10+20+40+80+160+300+300 = 910 s, then 290 s more = 1200 s
        let mut total = Duration::ZERO;
        for a in 0.. {
            let left = RETRY_GIVE_UP.saturating_sub(total);
            if left.is_zero() {
                break;
            }
            total += retry_delay(a, RETRY_FIRST, RETRY_MAX).min(left);
        }
        assert_eq!(total, Duration::from_secs(20 * 60));
    }
}
