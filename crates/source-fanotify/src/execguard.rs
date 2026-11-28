//! Execution guard (plan 2026-11-28 "active defence", M1): the kernel asks before a program is started from a
//! watched folder (`FAN_OPEN_EXEC_PERM`, kernel ≥ 5.0). Only folders where executable code does not belong are
//! marked (temporary folders, upload folders) – never system folders, so a slow or hanging agent can never block the
//! start of normal programs.
//!
//! Fail-open: if the agent exits, the kernel releases all waiting starts by itself. In trial mode (shadow) every start
//! is allowed **before** it is evaluated; only in enforcing mode is the (purely local, fast) decision awaited.

use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use anyhow::Result;

use super::{fanotify_init, fanotify_mark, FAN_CLOEXEC, FAN_MARK_ADD, FAN_Q_OVERFLOW, FANOTIFY_METADATA_VERSION, METADATA_LEN};

const FAN_CLASS_CONTENT: u32 = 0x0000_0004;
const FAN_OPEN_EXEC_PERM: u64 = 0x0004_0000;
const FAN_EVENT_ON_CHILD: u64 = 0x0800_0000;
const FAN_MARK_DONT_FOLLOW: u32 = 0x0000_0004;
const FAN_MARK_ONLYDIR: u32 = 0x0000_0008;
const FAN_MARK_FLUSH: u32 = 0x0000_0080;
const FAN_ALLOW: u32 = 0x01;
const FAN_DENY: u32 = 0x02;

pub struct ExecGuard {
    fd: OwnedFd,
    self_pid: i32,
    /// enforcing (deny) instead of trial mode – set by the agent from the central policy and the local key
    pub enforce: AtomicBool,
    /// last pass through the event loop (unix seconds; the loop wakes at least every 5 s) – for the watchdog: if the
    /// loop hangs, waiting program starts are not answered → systemd restarts the agent, the kernel releases them
    pub alive: AtomicI64,
}

fn now_s() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

impl ExecGuard {
    /// Permission group; fails on kernels without FAN_OPEN_EXEC_PERM / access permissions
    pub fn new() -> Result<ExecGuard> {
        let fd = fanotify_init(FAN_CLOEXEC | FAN_CLASS_CONTENT)?;
        let g = ExecGuard { fd, self_pid: std::process::id() as i32, enforce: AtomicBool::new(false), alive: AtomicI64::new(now_s()) };
        // probe: kernel knows FAN_OPEN_EXEC_PERM?
        g.watch("/tmp")?;
        Ok(g)
    }

    /// Watch one folder (programs directly in it); sub-folders need their own mark
    pub fn watch(&self, dir: &str) -> std::io::Result<()> {
        fanotify_mark(self.fd.as_raw_fd(), FAN_MARK_ADD | FAN_MARK_DONT_FOLLOW | FAN_MARK_ONLYDIR, FAN_OPEN_EXEC_PERM | FAN_EVENT_ON_CHILD, dir)
    }

    /// Remove every mark (safe mode, switching off): nothing is asked any more
    pub fn unwatch_all(&self) {
        let _ = fanotify_mark(self.fd.as_raw_fd(), FAN_MARK_FLUSH, 0, "/");
    }

    fn reply(&self, efd: i32, allow: bool) {
        // struct fanotify_response { __s32 fd; __u32 response; }
        let mut b = [0u8; 8];
        b[..4].copy_from_slice(&efd.to_ne_bytes());
        b[4..].copy_from_slice(&(if allow { FAN_ALLOW } else { FAN_DENY }).to_ne_bytes());
        // SAFETY: buffer valid, group fd valid
        unsafe { libc::write(self.fd.as_raw_fd(), b.as_ptr() as *const libc::c_void, b.len()) };
    }

    /// Event loop (blocking). `decide(path, pid, enforcing)` → true = deny. In trial mode the start is allowed first
    /// and `decide` is only called for the report (its result is ignored).
    pub fn run(&self, mut decide: impl FnMut(&str, i32, bool) -> bool) -> Result<()> {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            self.alive.store(now_s(), Ordering::Relaxed);
            let mut pfd = libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: one valid pollfd
            if unsafe { libc::poll(&mut pfd, 1, 5000) } <= 0 {
                continue; // timeout or EINTR: only refresh `alive`
            }
            // SAFETY: buf is valid
            let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e.into());
            }
            let n = n as usize;
            let mut off = 0usize;
            while off + METADATA_LEN <= n {
                let ev = &buf[off..n];
                let event_len = u32::from_ne_bytes(ev[0..4].try_into().unwrap()) as usize;
                let vers = ev[4];
                let mask = u64::from_ne_bytes(ev[8..16].try_into().unwrap());
                let efd = i32::from_ne_bytes(ev[16..20].try_into().unwrap());
                let pid = i32::from_ne_bytes(ev[20..24].try_into().unwrap());
                if event_len < METADATA_LEN || off + event_len > n || vers != FANOTIFY_METADATA_VERSION {
                    break;
                }
                off += event_len;
                if efd < 0 {
                    continue;
                }
                let perm = mask & FAN_OPEN_EXEC_PERM != 0 && mask & FAN_Q_OVERFLOW == 0;
                let path = std::fs::read_link(format!("/proc/self/fd/{efd}")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
                let enforce = self.enforce.load(Ordering::Relaxed) && pid != self.self_pid;
                if !perm || pid == self.self_pid || path.is_empty() {
                    self.reply(efd, true);
                } else if enforce {
                    let deny = decide(&path, pid, true);
                    self.reply(efd, !deny);
                } else {
                    // trial mode: allow first (never wait for the evaluation), then report
                    self.reply(efd, true);
                    let _ = decide(&path, pid, false);
                }
                // SAFETY: fd from the kernel, we close it
                unsafe { libc::close(efd) };
            }
        }
    }
}

/// Is this file a program or script (ELF magic or `#!`)? Reads at most 4 bytes through the event's descriptor path.
pub fn is_program(path: &str) -> bool {
    use std::io::Read;
    let mut b = [0u8; 4];
    std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut b)).is_ok() && (&b == b"\x7fELF" || &b[..2] == b"#!")
}
