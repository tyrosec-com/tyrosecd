//! Resumable, bounded download of release files (0.9.20, "compressed and optimized update download").
//!
//! Why: until 0.9.19 the whole download had a fixed overall timeout of 120 s. On a slow line (17 KB/s in Africa) a 16 MB
//! program never arrived, the attempt was repeated forever from byte 0. Now:
//! - **idle timeout** (no byte for `idle`) instead of a fixed overall limit, plus a generous overall limit per round
//! - the file is stored as `<data_dir>/update-dl/<key>.part` and **continued with HTTP `Range`** after any interruption
//!   (also across rounds and restarts); a server without range support is handled by starting from the beginning
//! - the content is **always verified against the signed manifest** (SHA-256 and size) before it is used; the resume
//!   itself needs no trust (a wrong or changed part just fails the hash and is downloaded again)
//! - an optional **compressed variant** (`<file>.zst`, listed in the signed manifest) is tried first by new agents; it is
//!   decompressed inside the agent (statically linked zstd, no external program), with a size limit and a hash check of
//!   the decompressed file. ANY failure of the compressed variant falls back to the plain file (see `update::fetch_release`).
//!
//! The requests always send `Accept-Encoding: identity`: a range request on a transparently compressed answer would
//! be meaningless, and the compressed variant is an explicit file, not a content coding.

use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sha2::Digest;

/// Kind of a download failure. Only `Transient` is worth repeating unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// network trouble, timeout, HTTP 408/425/429/5xx, connection closed early
    Transient,
    /// HTTP 404/410 for the file
    NotFound,
    /// hash or size does not match the signed manifest, or the data cannot be decoded
    Integrity,
    /// more data than the manifest allows (also decompression bomb)
    Limit,
    /// not enough disk space in the data directory
    Space,
    /// anything else (other HTTP status, local I/O error)
    Other,
}

/// Failure of a download. `new_bytes` = bytes of the file that arrived during this call (progress made before failing).
#[derive(Debug)]
pub struct DlError {
    pub kind: Kind,
    pub msg: String,
    pub new_bytes: u64,
}

impl fmt::Display for DlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}
impl std::error::Error for DlError {}

fn err(kind: Kind, msg: impl Into<String>) -> DlError {
    DlError { kind, msg: msg.into(), new_bytes: 0 }
}

/// Did this (already reported) error chain contain a temporary failure that still brought new bytes?
pub fn made_progress(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<DlError>().is_some_and(|d| d.kind == Kind::Transient && d.new_bytes > 0))
}

/// Does the error chain contain a temporary download failure?
pub fn is_transient_dl(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<DlError>().is_some_and(|d| d.kind == Kind::Transient))
}

/// Limits and timing of a download round (replaceable in tests).
#[derive(Clone, Debug)]
pub struct DlCfg {
    pub connect: Duration,
    /// no byte for this long = connection counts as failed
    pub idle: Duration,
    /// overall limit of one round (all connections together)
    pub total: Duration,
    /// at most this many connections per round (the first plus reconnects)
    pub connections: u32,
    /// shorten the pause between connections (tests)
    pub fast: bool,
}

impl Default for DlCfg {
    fn default() -> Self {
        DlCfg { connect: Duration::from_secs(20), idle: Duration::from_secs(60), total: Duration::from_secs(30 * 60), connections: 8, fast: false }
    }
}

/// What to download: URL, the expected size and SHA-256 of exactly these bytes (from the signed manifest).
#[derive(Clone, Debug)]
pub struct Target {
    pub url: String,
    pub size: u64,
    pub sha256: String,
}

impl Target {
    fn key(&self) -> String {
        self.sha256.chars().filter(|c| c.is_ascii_hexdigit()).take(16).collect()
    }
}

/// Extra room demanded in the data directory on top of the bytes still to come
const SPACE_MARGIN: u64 = 2 << 20;

pub fn dl_dir(data_dir: &str) -> PathBuf {
    Path::new(data_dir).join("update-dl")
}

/// Remove everything in the download folder that does not belong to one of `keep` (keys), and everything older than 14 days.
pub fn cleanup_stale(data_dir: &str, keep: &[String]) {
    let Ok(rd) = std::fs::read_dir(dl_dir(data_dir)) else { return };
    let now = std::time::SystemTime::now();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let owned = keep.iter().any(|k| name.starts_with(&format!("{k}.")));
        let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| now.duration_since(t).ok()).is_some_and(|d| d > Duration::from_secs(14 * 86400));
        if !owned || old {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Remove the whole download folder (after a successful update).
pub fn remove_all(data_dir: &str) {
    let _ = std::fs::remove_dir_all(dl_dir(data_dir));
}

/// Hash of a file; `None` if unreadable.
fn sha256_of(p: &Path) -> Option<String> {
    let mut f = std::fs::File::open(p).ok()?;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(hex::encode(h.finalize()))
}

fn free_space(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: st is filled by the kernel, c is a valid C string
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}

fn io_kind(e: &std::io::Error) -> Kind {
    if matches!(e.raw_os_error(), Some(libc::ENOSPC) | Some(libc::EDQUOT)) {
        Kind::Space
    } else {
        Kind::Other
    }
}

/// Parse "bytes a-b/total" -> (a, total)
fn parse_content_range(h: &str) -> Option<(u64, u64)> {
    let r = h.trim().strip_prefix("bytes ")?;
    let (range, total) = r.split_once('/')?;
    let (a, _b) = range.split_once('-')?;
    Some((a.trim().parse().ok()?, total.trim().parse().ok()?))
}

/// One connection: continue (or start) the part file. Returns `Ok(())` when the file has the full size,
/// otherwise an error (`Transient` for an interrupted body, with `new_bytes`).
fn one_connection(t: &Target, part: &Path, etag_file: &Path, cfg: &DlCfg, deadline: Instant) -> Result<(), DlError> {
    let have = std::fs::metadata(part).map(|m| m.len()).unwrap_or(0);
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(cfg.connect)
        .timeout_read(cfg.idle)
        .timeout_write(cfg.idle)
        .try_proxy_from_env(true)
        .build();
    let mut req = agent.get(&t.url).set("Accept-Encoding", "identity");
    if have > 0 {
        req = req.set("Range", &format!("bytes={have}-"));
        if let Ok(et) = std::fs::read_to_string(etag_file) {
            let et = et.trim();
            if !et.is_empty() && !et.starts_with("W/") {
                req = req.set("If-Range", et);
            }
        }
    }
    let resp = req.call().map_err(|e| match &e {
        ureq::Error::Transport(_) => err(Kind::Transient, format!("{}: {e}", t.url)),
        ureq::Error::Status(c, _) if matches!(*c, 408 | 425 | 429 | 500..=599) => err(Kind::Transient, format!("{}: {e}", t.url)),
        ureq::Error::Status(404 | 410, _) => err(Kind::NotFound, format!("{}: {e}", t.url)),
        ureq::Error::Status(416, _) => {
            // the part does not fit the file on the server: start from the beginning on the next connection
            let _ = std::fs::remove_file(part);
            err(Kind::Transient, format!("{}: range not satisfiable, starting from the beginning", t.url))
        }
        _ => err(Kind::Other, format!("{}: {e}", t.url)),
    })?;
    let status = resp.status();
    let encoded = resp.header("content-encoding").map(|v| !v.trim().eq_ignore_ascii_case("identity")).unwrap_or(false);
    let clen: Option<u64> = resp.header("content-length").and_then(|v| v.trim().parse().ok());
    let append = match status {
        206 => {
            let cr = resp.header("content-range").and_then(parse_content_range);
            if encoded || cr != Some((have, t.size)) {
                // not what we asked for (transparent coding, other offset or other total size): start over
                let _ = std::fs::remove_file(part);
                return Err(err(Kind::Transient, format!("{}: unexpected answer to the range request, starting from the beginning", t.url)));
            }
            true
        }
        200 => false, // no range support (or the file changed): from the beginning
        s => return Err(err(Kind::Other, format!("{}: HTTP {s}", t.url))),
    };
    if let Some(c) = clen {
        let expect = if append { t.size - have } else { t.size };
        if c > expect {
            return Err(err(Kind::Limit, format!("{}: server announces {c} bytes, at most {expect} expected", t.url)));
        }
        if c < expect {
            // a file that is shorter than the signed manifest says will never become complete: not worth resuming
            return Err(err(Kind::Integrity, format!("{}: server announces {c} bytes, {expect} expected", t.url)));
        }
    }
    if let Some(et) = resp.header("etag") {
        let _ = std::fs::write(etag_file, et);
    }
    if !append {
        let _ = std::fs::remove_file(part);
    }
    let start = if append { have } else { 0 };
    // room for the rest
    if let Some(free) = part.parent().and_then(free_space) {
        let need = (t.size - start) + SPACE_MARGIN;
        if free < need {
            return Err(err(Kind::Space, format!("not enough free space for the download in {} ({} KiB free, {} KiB needed)", part.parent().unwrap().display(), free / 1024, need / 1024)));
        }
    }
    let mut f = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().create(true).append(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(part).map_err(|e| DlError { kind: io_kind(&e), msg: format!("{}: {e}", part.display()), new_bytes: 0 })?
    };
    let mut r = resp.into_reader();
    let mut buf = vec![0u8; 64 * 1024];
    let mut got = 0u64;
    let fail = |kind, msg: String, got| DlError { kind, msg, new_bytes: got };
    loop {
        if Instant::now() > deadline {
            return Err(fail(Kind::Transient, "overall time limit of this round reached".into(), got));
        }
        let n = match r.read(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                let k = if e.kind() == std::io::ErrorKind::TimedOut || e.kind() == std::io::ErrorKind::WouldBlock { "no data" } else { "read error" };
                return Err(fail(Kind::Transient, format!("{}: {k} after {} of {} bytes: {e}", t.url, start + got, t.size), got));
            }
        };
        if n == 0 {
            break;
        }
        if start + got + n as u64 > t.size {
            return Err(fail(Kind::Limit, format!("{}: more data than the {} bytes of the manifest", t.url, t.size), got));
        }
        if let Err(e) = f.write_all(&buf[..n]) {
            return Err(fail(io_kind(&e), format!("{}: {e}", part.display()), got));
        }
        got += n as u64;
    }
    if start + got == t.size {
        Ok(())
    } else {
        Err(fail(Kind::Transient, format!("{}: connection closed after {} of {} bytes", t.url, start + got, t.size), got))
    }
}

/// Download `t` into `<data_dir>/update-dl/<key>.part` (resuming an existing part) and return the path of the complete file,
/// verified against `t.sha256`. One call = one round: up to `cfg.connections` connections within `cfg.total`.
/// On failure `DlError::new_bytes` tells how many bytes arrived during this call (progress for the caller's pause).
pub fn download(t: &Target, data_dir: &str, cfg: &DlCfg) -> Result<PathBuf, DlError> {
    let dir = dl_dir(data_dir);
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).map_err(|e| DlError { kind: io_kind(&e), msg: format!("{}: {e}", dir.display()), new_bytes: 0 })?;
    }
    let key = t.key();
    let part = dir.join(format!("{key}.part"));
    let etag = dir.join(format!("{key}.etag"));
    if std::fs::metadata(&part).map(|m| m.len()).unwrap_or(0) > t.size {
        let _ = std::fs::remove_file(&part);
    }
    // room first (no connection needed to know): the rest of the file plus a margin
    if let Some(free) = free_space(&dir) {
        let have = std::fs::metadata(&part).map(|m| m.len()).unwrap_or(0).min(t.size);
        let need = (t.size - have).saturating_add(SPACE_MARGIN);
        if free < need {
            return Err(err(Kind::Space, format!("not enough free space for the download in {} ({} KiB free, {} KiB needed)", dir.display(), free / 1024, need / 1024)));
        }
    }
    let deadline = Instant::now() + cfg.total;
    let resumed = std::fs::metadata(&part).map(|m| m.len() > 0).unwrap_or(false);
    let mut fresh_retry = resumed; // a wrong hash after resuming gets one retry from the beginning
    let (mut new_total, mut conn) = (0u64, 0u32);
    loop {
        let len = std::fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
        if len == t.size {
            match sha256_of(&part) {
                Some(h) if h == t.sha256 => return Ok(part),
                _ => {
                    let _ = std::fs::remove_file(&part);
                    let _ = std::fs::remove_file(&etag);
                    if fresh_retry {
                        fresh_retry = false;
                        continue;
                    }
                    return Err(DlError { kind: Kind::Integrity, msg: format!("checksum of {} does not match the manifest", t.url), new_bytes: new_total });
                }
            }
        }
        if Instant::now() > deadline {
            return Err(DlError { kind: Kind::Transient, msg: format!("{}: overall time limit of this round reached", t.url), new_bytes: new_total });
        }
        match one_connection(t, &part, &etag, cfg, deadline) {
            Ok(()) => {}
            Err(mut e) => {
                new_total += e.new_bytes;
                conn += 1;
                if e.kind == Kind::Transient && conn < cfg.connections {
                    // a connection that brought bytes before it broke: continue almost at once; otherwise back off
                    let d = if cfg.fast || e.new_bytes > 0 { Duration::from_millis(if cfg.fast { 20 } else { 1000 }) } else { crate::update::retry_delay(conn, new_total ^ conn as u64) };
                    std::thread::sleep(d.min(deadline.saturating_duration_since(Instant::now())));
                    continue;
                }
                e.new_bytes = new_total;
                return Err(e);
            }
        }
    }
}

/// Decompress a zstd file into memory: at most `raw_size` bytes (+1 to detect more), window limited to 16 MiB; the result must
/// have exactly `raw_size` bytes and hash `raw_sha256`.
pub fn unzstd_verified(path: &Path, raw_size: u64, raw_sha256: &str) -> Result<Vec<u8>, DlError> {
    let f = std::fs::File::open(path).map_err(|e| err(Kind::Other, format!("{}: {e}", path.display())))?;
    let mut dec = zstd::stream::read::Decoder::new(f).map_err(|e| err(Kind::Integrity, format!("zstd: {e}")))?;
    dec.window_log_max(24).map_err(|e| err(Kind::Integrity, format!("zstd: {e}")))?;
    let mut out: Vec<u8> = Vec::new();
    out.try_reserve_exact(raw_size as usize + 1).map_err(|_| err(Kind::Space, "not enough memory to unpack the update"))?;
    let mut lim = dec.take(raw_size + 1);
    lim.read_to_end(&mut out).map_err(|e| err(Kind::Integrity, format!("zstd: {e}")))?;
    if out.len() as u64 > raw_size {
        return Err(err(Kind::Limit, "unpacked file is larger than the manifest says"));
    }
    if out.len() as u64 != raw_size || hex::encode(sha2::Sha256::digest(&out)) != raw_sha256 {
        return Err(err(Kind::Integrity, "checksum of the unpacked file does not match the manifest"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
