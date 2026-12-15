//! Process starts when the agent runs in its own PID namespace (container with systemd, `docker run` without
//! `--pid=host`).
//!
//! The proc connector is of no use there: the kernel ignores subscriptions from outside the initial PID/user namespace
//! (`cn_proc_mcast_ctl`: "Events are reported with respect to the initial pid and user namespaces so ignore requestors
//! from other namespaces"), and when messages arrive anyway (another listener on the host subscribed) they carry PIDs
//! of the initial namespace, which mean a different process – or none – in the container's /proc.
//!
//! Instead a separate fanotify group with `FAN_OPEN_EXEC` on every file system that can hold programs. fanotify
//! reports the PID in the namespace of the reader (processes outside it come as PID 0 and are skipped), so the PID
//! fits the container's /proc. Plain notification, nothing is blocked.
//!
//! The event comes while `execve` opens the program, i.e. before the new image is in place. A process is therefore
//! taken up only once its program or command line differs from what it ran before the exec (its own previous entry in
//! the process memory, for a fresh fork child the parent) and its arguments are in place (the program link switches a
//! moment earlier): checked at once and then up to ~33 ms with growing pauses.
//! Events that change nothing (the ELF interpreter opened after the program, a failed exec) are dropped.
//!
//! Without fork/exit/uid messages: exits are noticed by a /proc check every 5 s, parents are read on exec, and the
//! change of user (setuid) is not reported in this mode. On a normal host (initial PID namespace) none of this runs.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tyrosd_core::proctable;
use tyrosd_core::supervise::{Beat, Exit};

/// inode of the initial PID namespace (`PROC_PID_INIT_INO`, fixed since Linux 3.8)
const PID_INIT_INO: &str = "pid:[4026531836]";

const FAN_CLOEXEC: u32 = 0x0000_0001;
const FAN_NONBLOCK: u32 = 0x0000_0002;
const FAN_CLASS_NOTIF: u32 = 0x0000_0000;
const FAN_MARK_ADD: u32 = 0x0000_0001;
const FAN_MARK_FILESYSTEM: u32 = 0x0000_0100;
const FAN_OPEN_EXEC: u64 = 0x0000_1000;
const FAN_Q_OVERFLOW: u64 = 0x0000_4000;
const METADATA_LEN: usize = 24;
const FANOTIFY_METADATA_VERSION: u8 = 3;

/// Pauses between the checks of a pending exec (sum ≈ 33 ms): short at first – a command like `id` lives well under a
/// millisecond after its exec, and the event comes before the exec is done
const RETRY: &[Duration] = &[
    Duration::from_micros(50),
    Duration::from_micros(50),
    Duration::from_micros(50),
    Duration::from_micros(50),
    Duration::from_micros(100),
    Duration::from_micros(100),
    Duration::from_micros(100),
    Duration::from_micros(250),
    Duration::from_micros(250),
    Duration::from_millis(1),
    Duration::from_millis(2),
    Duration::from_millis(4),
    Duration::from_millis(8),
    Duration::from_millis(16),
];
/// A process taken up this recently that ends before it changed again: the event was the tail of that same exec
const TAIL: Duration = Duration::from_millis(100);
/// File system types that never hold programs
const PSEUDO: &[&str] = &[
    "proc", "sysfs", "cgroup", "cgroup2", "devpts", "mqueue", "debugfs", "tracefs", "securityfs", "pstore", "bpf",
    "configfs", "fusectl", "binfmt_misc", "autofs", "hugetlbfs", "nsfs", "rpc_pipefs", "selinuxfs", "efivarfs",
];

/// Does the agent run in a PID namespace other than the initial one (container without `--pid=host`)? `false` when
/// it cannot be determined (no /proc, kernel < 3.8) – then everything stays as on a normal host.
pub fn own_pid_namespace() -> bool {
    std::fs::read_link("/proc/self/ns/pid").is_ok_and(|l| in_child_namespace(&l.to_string_lossy()))
}

/// `pid:[…]` link of a PID namespace → is it not the initial one?
pub fn in_child_namespace(link: &str) -> bool {
    link.starts_with("pid:[") && link != PID_INIT_INO
}

/// Mount points of /proc/self/mountinfo whose file system can hold programs (no pseudo file systems, no `noexec`)
pub fn exec_mounts(mountinfo: &str) -> Vec<String> {
    let mut out = Vec::new();
    for l in mountinfo.lines() {
        let Some((left, right)) = l.split_once(" - ") else { continue };
        let f: Vec<&str> = left.split(' ').collect();
        let (Some(mp), Some(opts)) = (f.get(4), f.get(5)) else { continue };
        let Some(fstype) = right.split(' ').next() else { continue };
        if PSEUDO.contains(&fstype) || opts.split(',').any(|o| o == "noexec") {
            continue;
        }
        out.push(unescape(mp));
    }
    out
}

/// `\040` & co. in mountinfo paths
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            out.push((b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Program and command line of a process – what changes with an exec
#[derive(Clone, Debug, PartialEq)]
pub struct Image {
    pub exe: String,
    pub cmdline: Vec<u8>,
}

fn image(pid: i32) -> Option<Image> {
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?.to_string_lossy().into_owned();
    Some(Image { exe, cmdline })
}

/// State of a pending exec
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum State {
    /// still the image from before the exec
    Same,
    /// new program, but its command line is not set up yet (the kernel switches the program link a moment before it
    /// places the arguments – read then, the command line is empty)
    Partial,
    /// new program with its command line
    Done,
    /// process no longer readable
    Gone,
}

/// Where is process `pid` with its exec, compared with the image `before`?
fn state(pid: i32, before: Option<&Image>) -> State {
    let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) else { return State::Gone };
    let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else { return State::Gone };
    classify(&Image { exe: exe.to_string_lossy().into_owned(), cmdline }, before)
}

/// `now` against the image before the exec (None: unknown)
pub fn classify(now: &Image, before: Option<&Image>) -> State {
    if !exec_done(now, before) {
        State::Same
    } else if now.cmdline.is_empty() {
        State::Partial
    } else {
        State::Done
    }
}

fn image_of(e: &proctable::Entry) -> Image {
    // the process memory keeps the command line joined with spaces: compare in the same form
    Image { exe: e.exe.clone(), cmdline: e.cmdline.as_bytes().to_vec() }
}

fn joined(cmdline: &[u8]) -> Vec<u8> {
    let s: Vec<String> = cmdline.split(|c| *c == 0).filter(|s| !s.is_empty()).map(|s| String::from_utf8_lossy(s).into_owned()).collect();
    s.join(" ").chars().take(1024).collect::<String>().into_bytes()
}

/// Has the exec taken place? `before` = image before the exec (None: unknown → yes)
pub fn exec_done(now: &Image, before: Option<&Image>) -> bool {
    match before {
        None => true,
        Some(b) => now.exe != b.exe || joined(&now.cmdline) != joined(&b.cmdline),
    }
}

/// start time (field 22 of /proc/<pid>/stat) and parent
fn stat(pid: i32) -> Option<(Option<u64>, i32)> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest: Vec<&str> = s.get(s.rfind(')')? + 2..)?.split_whitespace().collect();
    Some((rest.get(19).and_then(|x| x.parse().ok()), rest.get(1)?.parse().ok()?))
}

/// Image before the exec: the process's own entry (same start time) or, for a fresh fork child, its parent
fn before(pid: i32) -> Option<Image> {
    let (start, ppid) = stat(pid)?;
    if let Some(e) = proctable::get(pid, start).filter(|e| e.start.is_some() && e.start == start) {
        return Some(image_of(&e));
    }
    image(ppid).map(|i| Image { cmdline: joined(&i.cmdline), ..i })
}

struct Pending {
    before: Option<Image>,
    /// the new program was seen (without command line yet)
    seen_new: bool,
    tries: usize,
    due: Instant,
}

/// Listens for program starts (fanotify) and keeps the process memory up to date, calls `on_exec(pid)` for every
/// process start until `stop` is set. Same contract as `procconn::listen` (without user changes).
pub fn listen(stop: &AtomicBool, beat: &Beat, mut on_exec: impl FnMut(u32)) -> Result<(), Exit> {
    let unavailable = |what: &str| Exit::Unavailable(format!("{what}: {}", std::io::Error::last_os_error()));
    // SAFETY: plain system call, result checked
    let fd = unsafe {
        libc::fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK, (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as u32)
    };
    if fd < 0 {
        return Err(unavailable("fanotify_init"));
    }
    let _guard = Fd(fd);
    let mounts = exec_mounts(&std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default());
    let mut devs = std::collections::HashSet::new();
    for m in &mounts {
        let Ok(md) = std::fs::metadata(m) else { continue };
        if !devs.insert(md.dev()) {
            continue;
        }
        let Ok(c) = std::ffi::CString::new(m.as_str()) else { continue };
        // SAFETY: valid path, result checked
        if unsafe { libc::fanotify_mark(fd, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, FAN_OPEN_EXEC, libc::AT_FDCWD, c.as_ptr()) } < 0 {
            devs.remove(&md.dev());
        }
    }
    if devs.is_empty() {
        return Err(unavailable("fanotify_mark (FAN_OPEN_EXEC, kernel >= 5.0)"));
    }
    proctable::set_active(true);
    proctable::resync();
    let mut buf = vec![0u8; 64 * 1024];
    let mut pending: HashMap<i32, Pending> = HashMap::new();
    let mut taken: HashMap<i32, Instant> = HashMap::new();
    let mut last_sweep = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        beat.tick();
        // wait for events; with pending execs only until the next is due
        let wait = pending.values().map(|p| p.due.saturating_duration_since(Instant::now())).min().unwrap_or(Duration::from_secs(1));
        let ts = libc::timespec { tv_sec: wait.as_secs() as _, tv_nsec: wait.subsec_nanos() as _ };
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd
        let r = unsafe { libc::ppoll(&mut pfd, 1, &ts, std::ptr::null()) };
        if r > 0 {
            // SAFETY: buf is valid for its length
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if !matches!(e.raw_os_error(), Some(libc::EAGAIN) | Some(libc::EINTR)) {
                    proctable::set_active(false);
                    return Err(Exit::Failed(format!("read: {e}")));
                }
            } else {
                let mut overflow = false;
                parse(&buf[..n as usize], &mut |pid, ovf| {
                    overflow |= ovf;
                    if pid > 0 && !pending.contains_key(&pid) {
                        pending.insert(pid, Pending { before: before(pid), seen_new: false, tries: 0, due: Instant::now() });
                    }
                });
                if overflow {
                    proctable::LOST.fetch_add(1, Ordering::Relaxed);
                    proctable::resync();
                }
            }
        }
        // check the execs that are due
        let now = Instant::now();
        let due: Vec<i32> = pending.iter().filter(|(_, p)| p.due <= now).map(|(pid, _)| *pid).collect();
        for pid in due {
            let p = pending.get_mut(&pid).expect("due pid is pending");
            let st = state(pid, p.before.as_ref());
            let take = match st {
                State::Done => true,
                State::Same | State::Partial if p.tries < RETRY.len() => {
                    p.due = Instant::now() + RETRY[p.tries];
                    p.tries += 1;
                    p.seen_new |= st == State::Partial;
                    continue;
                }
                // new program without arguments after ~33 ms (argv may be empty on purpose)
                State::Partial => true,
                // unchanged after ~33 ms: tail of an exec already taken up (ELF interpreter) or a failed exec
                State::Same => false,
                // ended before it was seen complete: count it if the new program was seen or it was not taken up just
                // before (then the event was the tail of that exec)
                State::Gone => p.seen_new || !taken.get(&pid).is_some_and(|t| t.elapsed() < TAIL),
            };
            pending.remove(&pid);
            if take {
                let e = proctable::on_exec(pid);
                // parent that started before the agent or was forked later: into the memory for the chain
                if e.ppid > 1 && proctable::get(e.ppid, None).is_none() {
                    if let Some(pe) = proctable::read(e.ppid) {
                        proctable::insert(pe);
                    }
                }
                taken.insert(pid, Instant::now());
                on_exec(pid as u32);
            }
        }
        if last_sweep.elapsed() >= Duration::from_secs(5) {
            last_sweep = Instant::now();
            proctable::sweep_exited();
            taken.retain(|_, t| t.elapsed() < TAIL);
        }
    }
    proctable::set_active(false);
    Ok(())
}

/// Evaluate fanotify events: calls `on(pid, overflow)` per event and closes the file descriptors
pub fn parse(b: &[u8], on: &mut impl FnMut(i32, bool)) {
    let mut off = 0usize;
    while off + METADATA_LEN <= b.len() {
        let ev = &b[off..];
        let event_len = u32::from_ne_bytes(ev[0..4].try_into().unwrap()) as usize;
        let vers = ev[4];
        let mask = u64::from_ne_bytes(ev[8..16].try_into().unwrap());
        let efd = i32::from_ne_bytes(ev[16..20].try_into().unwrap());
        let pid = i32::from_ne_bytes(ev[20..24].try_into().unwrap());
        if event_len < METADATA_LEN || off + event_len > b.len() || vers != FANOTIFY_METADATA_VERSION {
            return;
        }
        if efd >= 0 {
            // SAFETY: descriptor from the kernel, closed once
            unsafe { libc::close(efd) };
        }
        if mask & FAN_Q_OVERFLOW != 0 {
            on(0, true);
        } else if mask & FAN_OPEN_EXEC != 0 {
            on(pid, false);
        }
        off += event_len;
    }
}

struct Fd(i32);
impl Drop for Fd {
    fn drop(&mut self) {
        // SAFETY: own fd
        unsafe { libc::close(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_detection() {
        assert!(!in_child_namespace("pid:[4026531836]"), "initial namespace (normal host)");
        assert!(in_child_namespace("pid:[4026532644]"), "container");
        assert!(!in_child_namespace(""));
    }

    #[test]
    fn mounts_with_programs() {
        let mi = "\
199 148 0:48 / / rw,relatime - overlay overlay rw,lowerdir=/a
201 199 0:71 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
202 199 0:72 / /dev rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755
205 202 0:74 / /dev/mqueue rw,nosuid,nodev,noexec,relatime - mqueue mqueue rw
206 199 0:75 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw
210 199 254:1 /docker/volumes/www/_data /var/www rw,relatime - ext4 /dev/vda1 rw
211 199 0:80 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw
212 199 0:81 / /dev/shm rw,nosuid,nodev,noexec - tmpfs shm rw
213 199 254:1 / /srv/my\\040site rw - ext4 /dev/vda1 rw
";
        assert_eq!(exec_mounts(mi), vec!["/", "/dev", "/var/www", "/tmp", "/srv/my site"]);
    }

    #[test]
    fn exec_is_recognised_by_a_changed_image() {
        let sh = Image { exe: "/usr/bin/dash".into(), cmdline: b"sh -c id; uname -a".to_vec() };
        // forked child before the exec: still the parent's image (raw command line with NUL separators)
        let pre = Image { exe: "/usr/bin/dash".into(), cmdline: b"sh\0-c\0id; uname -a\0".to_vec() };
        assert!(!exec_done(&pre, Some(&sh)));
        let id = Image { exe: "/usr/bin/id".into(), cmdline: b"id\0".to_vec() };
        assert!(exec_done(&id, Some(&sh)));
        // same program, other command line (bash -c "bash x")
        let b2 = Image { exe: "/usr/bin/dash".into(), cmdline: b"sh\0/tmp/x.sh\0".to_vec() };
        assert!(exec_done(&b2, Some(&sh)));
        assert!(exec_done(&id, None), "nothing known before: take it");
        // program link already switched, arguments not yet in place (measured in the lab: empty command line)
        let half = Image { exe: "/usr/bin/id".into(), cmdline: vec![] };
        assert_eq!(classify(&half, Some(&sh)), State::Partial);
        assert_eq!(classify(&id, Some(&sh)), State::Done);
        assert_eq!(classify(&pre, Some(&sh)), State::Same);
    }

    fn ev(mask: u64, pid: i32) -> Vec<u8> {
        let mut m = vec![0u8; METADATA_LEN];
        m[0..4].copy_from_slice(&(METADATA_LEN as u32).to_ne_bytes());
        m[4] = FANOTIFY_METADATA_VERSION;
        m[6..8].copy_from_slice(&(METADATA_LEN as u16).to_ne_bytes());
        m[8..16].copy_from_slice(&mask.to_ne_bytes());
        m[16..20].copy_from_slice(&(-1i32).to_ne_bytes());
        m[20..24].copy_from_slice(&pid.to_ne_bytes());
        m
    }

    #[test]
    fn parses_events() {
        let mut b = ev(FAN_OPEN_EXEC, 12);
        b.extend(ev(FAN_OPEN_EXEC, 0)); // process outside the namespace
        b.extend(ev(FAN_Q_OVERFLOW, -1));
        b.extend(ev(0x20, 13)); // other event type
        let mut got = vec![];
        parse(&b, &mut |p, o| got.push((p, o)));
        assert_eq!(got, vec![(12, false), (0, false), (0, true)]);
    }
}
