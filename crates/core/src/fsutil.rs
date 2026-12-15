//! Safe reading of configuration files (plan A2-5, findings E2 2-4).
//!
//! Persistence and shell files (sudoers, cron, profile, .bashrc, rc.local …) were read with `fs::read_to_string`: a 1 GB
//! file filled the memory (OOM), a FIFO blocked `open`, `/crontab -> /dev/zero` was read endlessly, and a hanging
//! NFS/FUSE mount blocked the thread in the kernel (D state, not even SIGKILL helps). `safe_read` never does that:
//!
//! 1. Network/FUSE file systems are recognised **without touching them** (`/proc/self/mountinfo`, longest mount point
//!    wins) and are never opened (`autofs`, `nfs*`, `cifs`/`smb*`, `fuse*`, `9p`, `ceph`, `glusterfs`, `afs`, `lustre` …).
//! 2. `symlink_metadata` first; a symbolic link is resolved once (`canonicalize`) and the *target* is judged the same way
//!    (dotfiles managed by a repository keep working); only regular files are opened.
//! 3. Open with `O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC` (a FIFO or device never blocks `open`), `fstat` on the descriptor
//!    (regular file, size) and `fstatfs` (second line of defence for mounts the table did not show).
//! 4. Read at most `max_bytes` (`take`), never the whole file.
//!
//! Missing files, no rights, wrong type, too large, network file system: `None` (counted, see `skipped`).

use std::fs::File;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Default limit for persistence/shell/sudoers/cron files (real ones are a few KB)
pub const CONFIG_MAX: u64 = 2 << 20;

static BIG: AtomicU64 = AtomicU64::new(0);
static SPECIAL: AtomicU64 = AtomicU64::new(0);
static NET: AtomicU64 = AtomicU64::new(0);

/// How many files were left out so far (process-wide): `(too large, special type, network/FUSE)`
pub fn skipped() -> (u64, u64, u64) {
    (BIG.load(Ordering::Relaxed), SPECIAL.load(Ordering::Relaxed), NET.load(Ordering::Relaxed))
}

/// Why a file was not read
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    /// missing / no rights / other error (not counted)
    Gone,
    /// FIFO, device, socket, directory (counted)
    Special,
    /// network or FUSE file system (counted)
    Network,
}

/// Is a mount of this type "not local" (blocking is possible, the content belongs to others)?
pub fn network_fstype(t: &str) -> bool {
    t.starts_with("nfs")
        || t.starts_with("fuse")
        || t.starts_with("smb")
        || matches!(t, "cifs" | "ceph" | "glusterfs" | "9p" | "afs" | "lustre" | "ncpfs" | "davfs" | "autofs" | "gpfs" | "vboxsf" | "vmhgfs" | "coda" | "beegfs" | "orangefs")
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 4 <= b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            let v = (b[i + 1] - b'0') as u32 * 64 + (b[i + 2] - b'0') as u32 * 8 + (b[i + 3] - b'0') as u32;
            out.push(char::from_u32(v).unwrap_or('?'));
            i += 4;
        } else {
            out.push(b[i] as char);
            i += 1;
        }
    }
    out
}

/// Mount points of network/FUSE file systems and of all other mounts (for "longest mount point wins")
fn parse_mounts(mountinfo: &str) -> Vec<(String, bool)> {
    let mut v: Vec<(String, bool)> = mountinfo
        .lines()
        .filter_map(|l| {
            let (pre, post) = l.split_once(" - ")?;
            let mp = unescape(pre.split_whitespace().nth(4)?);
            let t = post.split_whitespace().next()?;
            Some((mp, network_fstype(t)))
        })
        .collect();
    v.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    v
}

fn under(path: &str, mp: &str) -> bool {
    mp == "/" || path == mp || path.strip_prefix(mp.trim_end_matches('/')).is_some_and(|r| r.starts_with('/'))
}

/// Is `path` (lexical, absolute) below a network/FUSE mount according to the mount table text? Pure function (tests).
pub fn network_path_in(mountinfo: &str, path: &str) -> bool {
    parse_mounts(mountinfo).iter().find(|(mp, _)| under(path, mp)).map(|(_, n)| *n).unwrap_or(false)
}

type Table = Mutex<Option<(Instant, Vec<(String, bool)>)>>;

fn network_path(path: &str) -> bool {
    static T: Table = Mutex::new(None);
    let Ok(mut g) = T.lock() else { return false };
    let fresh = g.as_ref().is_some_and(|(t, _)| t.elapsed() < Duration::from_secs(30));
    if !fresh {
        // the mount table itself is a kernel file (no I/O to any mounted file system); capped
        let txt = File::open("/proc/self/mountinfo")
            .ok()
            .map(|f| {
                let mut s = String::new();
                let _ = f.take(2 << 20).read_to_string(&mut s);
                s
            })
            .unwrap_or_default();
        // only mounts that matter are kept: network ones plus "/" (everything else is local anyway, but must shadow
        // a network mount above it – so keep all, the table is small)
        *g = Some((Instant::now(), parse_mounts(&txt)));
    }
    g.as_ref().map(|(_, v)| v.iter().find(|(mp, _)| under(path, mp)).map(|(_, n)| *n).unwrap_or(false)).unwrap_or(false)
}

/// Is this absolute path below a network/FUSE mount (mount table only, nothing is touched)?
pub fn is_network_path(path: &Path) -> bool {
    path.to_str().is_some_and(network_path)
}

const FS_NFS: u64 = 0x6969;
const FS_SMB: u64 = 0x517B;
const FS_CIFS: u64 = 0xFF53_4D42;
const FS_SMB2: u64 = 0xFE53_4D42;
const FS_FUSE: u64 = 0x6573_5546;
const FS_AUTOFS: u64 = 0x0187;
const FS_9P: u64 = 0x0102_1997;
const FS_CEPH: u64 = 0x00C3_6400;
const FS_AFS: u64 = 0x5346_414F;
const FS_CODA: u64 = 0x7375_7245;
const FS_NCP: u64 = 0x564C;
const FS_LUSTRE: u64 = 0x0BD0_0BD0;
const FS_VBOX: u64 = 0x786F_4256;

/// `fstatfs` on an open descriptor: network/FUSE type?
fn fd_is_network(f: &File) -> bool {
    // SAFETY: st is filled by the kernel; fd is valid for the lifetime of `f`
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(f.as_raw_fd(), &mut st) } != 0 {
        return false;
    }
    let t = (st.f_type as i64 as u64) & 0xFFFF_FFFF;
    matches!(t, FS_NFS | FS_SMB | FS_CIFS | FS_SMB2 | FS_FUSE | FS_AUTOFS | FS_9P | FS_CEPH | FS_AFS | FS_CODA | FS_NCP | FS_LUSTRE | FS_VBOX)
}

/// Opens a regular file (a symbolic link is resolved once) without any chance to block on `open` (FIFO, device, socket: `Err`);
/// network mounts are NOT excluded here (callers that must read such files, e.g. WordPress core checksums, use this one).
pub fn open_regular_any(path: &Path) -> std::io::Result<File> {
    let lm = std::fs::symlink_metadata(path)?;
    let target = if lm.file_type().is_symlink() { std::fs::canonicalize(path)? } else { path.to_path_buf() };
    if !lm.file_type().is_symlink() && !lm.file_type().is_file() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file"));
    }
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NOCTTY).open(&target)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file"));
    }
    Ok(f)
}

/// Opens a regular local file without any chance to block; returns the file and its size.
pub fn open_regular(path: &Path) -> Result<(File, u64), Skip> {
    let Some(ps) = path.to_str() else { return Err(Skip::Gone) };
    if network_path(ps) {
        NET.fetch_add(1, Ordering::Relaxed);
        return Err(Skip::Network);
    }
    let lm = std::fs::symlink_metadata(path).map_err(|_| Skip::Gone)?;
    let mut target: PathBuf = path.to_path_buf();
    if lm.file_type().is_symlink() {
        // one resolution; the target is judged like any other path (never opened if it lies on a network mount)
        target = std::fs::canonicalize(path).map_err(|_| Skip::Gone)?;
        if network_path(target.to_str().unwrap_or("")) {
            NET.fetch_add(1, Ordering::Relaxed);
            return Err(Skip::Network);
        }
    } else if !lm.file_type().is_file() {
        SPECIAL.fetch_add(1, Ordering::Relaxed);
        return Err(Skip::Special);
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NOCTTY)
        .open(&target)
        .map_err(|_| Skip::Gone)?;
    let m = f.metadata().map_err(|_| Skip::Gone)?;
    if !m.is_file() {
        SPECIAL.fetch_add(1, Ordering::Relaxed);
        return Err(Skip::Special);
    }
    if fd_is_network(&f) {
        NET.fetch_add(1, Ordering::Relaxed);
        return Err(Skip::Network);
    }
    Ok((f, m.size()))
}

/// `read_dir` that never touches a network/FUSE mount (a hanging mount blocks even the listing): `None` there (counted) and on errors
pub fn read_dir_local(path: impl AsRef<Path>) -> Option<std::fs::ReadDir> {
    let p = path.as_ref();
    if is_network_path(p) {
        NET.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    std::fs::read_dir(p).ok()
}

/// Content of a regular local file of at most `max_bytes` (`None`: missing, special, network/FUSE or larger).
pub fn safe_read(path: impl AsRef<Path>, max_bytes: u64) -> Option<Vec<u8>> {
    let (f, size) = open_regular(path.as_ref()).ok()?;
    if size > max_bytes {
        BIG.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let mut buf = Vec::with_capacity(size.min(max_bytes) as usize);
    f.take(max_bytes + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > max_bytes {
        // grew while reading
        BIG.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    Some(buf)
}

/// Like `safe_read`, as text (invalid UTF-8 is replaced, like `String::from_utf8_lossy`)
pub fn safe_read_string(path: impl AsRef<Path>, max_bytes: u64) -> Option<String> {
    safe_read(path, max_bytes).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Head of a file: at most `max_bytes`; a larger file is **not** left out but read up to the limit (counted in
/// `skipped().0`), so padding a file does not hide its first part. Second value: file was cut.
pub fn safe_read_head(path: impl AsRef<Path>, max_bytes: u64) -> Option<(String, bool)> {
    let (f, size) = open_regular(path.as_ref()).ok()?;
    let mut buf = Vec::with_capacity(size.min(max_bytes) as usize);
    f.take(max_bytes + 1).read_to_end(&mut buf).ok()?;
    let cut = buf.len() as u64 > max_bytes;
    if cut {
        buf.truncate(max_bytes as usize);
        BIG.fetch_add(1, Ordering::Relaxed);
    }
    Some((String::from_utf8_lossy(&buf).into_owned(), cut))
}

/// Text of a configuration file (limit `CONFIG_MAX`, head if larger); empty if it cannot be read – the former
/// `read_to_string(..).unwrap_or_default()`
pub fn config_text(path: impl AsRef<Path>) -> String {
    safe_read_head(path, CONFIG_MAX).map(|(s, _)| s).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("tyrosd-fsutil-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn mkfifo(p: &Path) {
        let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    }

    #[test]
    fn normal_file_is_read_up_to_the_limit() {
        let d = tmp("normal");
        std::fs::write(d.join("a"), "root ALL=(ALL) ALL\n").unwrap();
        assert_eq!(safe_read_string(d.join("a"), 1024).unwrap(), "root ALL=(ALL) ALL\n");
        assert_eq!(safe_read(d.join("a"), 19).unwrap().len(), 19);
        assert!(safe_read(d.join("a"), 18).is_none(), "larger than the limit: not read");
        assert!(safe_read(d.join("missing"), 10).is_none());
        let (h, cut) = safe_read_head(d.join("a"), 4).unwrap();
        assert_eq!((h.as_str(), cut), ("root", true));
        let (h, cut) = safe_read_head(d.join("a"), 1000).unwrap();
        assert_eq!((h.len(), cut), (19, false));
        assert_eq!(config_text(d.join("missing")), "");
    }

    #[test]
    fn huge_sparse_file_is_never_read_whole() {
        let d = tmp("big");
        let f = File::create(d.join("big")).unwrap();
        f.set_len(1 << 30).unwrap(); // 1 GB sparse
        let b0 = skipped().0;
        assert!(safe_read(d.join("big"), 4 << 20).is_none());
        let (s, cut) = safe_read_head(d.join("big"), 64 * 1024).unwrap();
        assert!(cut);
        assert_eq!(s.len(), 64 * 1024);
        assert!(skipped().0 >= b0 + 2);
    }

    #[test]
    fn fifo_never_blocks() {
        let d = tmp("fifo");
        mkfifo(&d.join("p"));
        let t = Instant::now();
        assert!(safe_read(d.join("p"), 1024).is_none());
        assert!(safe_read_head(d.join("p"), 1024).is_none());
        assert_eq!(config_text(d.join("p")), "");
        assert!(t.elapsed() < Duration::from_secs(2));
        // a symbolic link to a FIFO as well
        std::os::unix::fs::symlink(d.join("p"), d.join("l")).unwrap();
        assert!(safe_read(d.join("l"), 1024).is_none());
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn devices_and_links_to_devices_are_skipped() {
        let d = tmp("dev");
        std::os::unix::fs::symlink("/dev/zero", d.join("z")).unwrap();
        std::os::unix::fs::symlink("/dev/null", d.join("n")).unwrap();
        let t = Instant::now();
        assert!(safe_read(d.join("z"), 1 << 20).is_none());
        assert!(safe_read_head(d.join("z"), 1 << 20).is_none());
        assert!(safe_read(d.join("n"), 1 << 20).is_none());
        assert!(safe_read("/dev/zero", 1 << 20).is_none());
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn directory_and_symlink_loop_are_skipped() {
        let d = tmp("dir");
        std::fs::create_dir(d.join("sub")).unwrap();
        assert!(safe_read(d.join("sub"), 10).is_none());
        std::os::unix::fs::symlink(d.join("b"), d.join("a")).unwrap();
        std::os::unix::fs::symlink(d.join("a"), d.join("b")).unwrap();
        assert!(safe_read(d.join("a"), 10).is_none());
    }

    #[test]
    fn symlink_to_regular_file_is_followed() {
        // dotfiles managed in a repository: ~/.bashrc -> ~/dotfiles/bashrc must stay visible
        let d = tmp("link");
        std::fs::write(d.join("real"), "alias ll='ls -l'\n").unwrap();
        std::os::unix::fs::symlink(d.join("real"), d.join(".bashrc")).unwrap();
        assert_eq!(safe_read_string(d.join(".bashrc"), 1024).unwrap(), "alias ll='ls -l'\n");
    }

    #[test]
    fn growing_file_is_cut_at_the_limit() {
        let d = tmp("grow");
        let mut f = File::create(d.join("g")).unwrap();
        f.write_all(&vec![b'x'; 5000]).unwrap();
        drop(f);
        assert_eq!(safe_read_head(d.join("g"), 1000).unwrap().0.len(), 1000);
    }

    const MI: &str = "\
22 1 8:1 / / rw - ext4 /dev/sda1 rw
30 22 0:30 / /home/alice rw - nfs4 srv:/h rw
31 22 0:31 / /srv/with\\040space rw - fuse.sshfs u@h:/ rw
32 30 0:32 / /home/alice/local rw - ext4 /dev/sdb1 rw
33 22 0:33 / /mnt/auto rw - autofs systemd-1 rw
34 22 0:34 / /mnt/d rw - 9p drvfs rw
35 22 0:35 / /boot rw - vfat /dev/sda2 rw
";

    #[test]
    fn mount_table_longest_mount_wins() {
        assert!(network_path_in(MI, "/home/alice/.bashrc"));
        assert!(!network_path_in(MI, "/home/alice/local/.bashrc"), "a local mount above the network mount shadows it");
        assert!(!network_path_in(MI, "/home/bob/.bashrc"));
        assert!(!network_path_in(MI, "/etc/sudoers"));
        assert!(network_path_in(MI, "/srv/with space/x"), "escaped space");
        assert!(network_path_in(MI, "/mnt/auto/x"));
        assert!(network_path_in(MI, "/mnt/d/data/x"));
        assert!(!network_path_in(MI, "/mnt/data/x"), "prefix of a name is not a mount");
        assert!(!network_path_in(MI, "/boot/grub"));
        assert!(!network_path_in("", "/etc/x"), "no table: local");
        assert!(!network_path_in("garbage\nmore garbage", "/etc/x"));
    }

    #[test]
    fn fstypes() {
        for t in ["nfs", "nfs4", "cifs", "smb3", "smbfs", "fuse", "fuse.sshfs", "fuseblk", "autofs", "9p", "ceph", "glusterfs", "afs", "lustre"] {
            assert!(network_fstype(t), "{t}");
        }
        for t in ["ext4", "xfs", "btrfs", "overlay", "tmpfs", "zfs", "vfat", "f2fs", "proc", "virtiofs"] {
            assert!(!network_fstype(t), "{t}");
        }
    }

    #[test]
    fn open_regular_any_never_blocks() {
        let d = tmp("any");
        mkfifo(&d.join("p"));
        std::fs::write(d.join("f"), "x").unwrap();
        std::os::unix::fs::symlink(d.join("p"), d.join("lp")).unwrap();
        std::os::unix::fs::symlink(d.join("f"), d.join("lf")).unwrap();
        let t = Instant::now();
        assert!(open_regular_any(&d.join("p")).is_err() && open_regular_any(&d.join("lp")).is_err() && open_regular_any(Path::new("/dev/zero")).is_err());
        assert!(open_regular_any(&d.join("f")).is_ok() && open_regular_any(&d.join("lf")).is_ok() && open_regular_any(&d.join("none")).is_err());
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn real_local_file_system_is_not_network() {
        // /etc/passwd exists on every Linux; /tmp too
        let (_f, _) = open_regular(Path::new("/etc/passwd")).expect("local");
    }
}
