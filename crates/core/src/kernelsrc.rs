//! Process starts seen by the optional kernel sensor (eBPF, `tyrosd-ebpf`) next to the proc connector (stage E2.1).
//!
//! Two modes, both off unless the eBPF sensor runs:
//! * **shadow** (default): the kernel events are only compared with what the proc connector reported - counters
//!   `both` / `new_only` / `old_only` / `argv_gain` - nothing else changes, no rule sees the kernel data.
//! * **live**: when the proc connector could not read a process in time (`EXEC_GONE`), the process table gets the
//!   kernel's entry (program, command line, user) instead of an empty one, so the existing rules see short-lived
//!   programs completely. The proc connector stays the primary source and is never switched off.
//!
//! Matching is by PID within a few seconds (the two sources report the same start within milliseconds).

use crate::proctable::Entry;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const OFF: u8 = 0;
pub const SHADOW: u8 = 1;
pub const LIVE: u8 = 2;
static MODE: AtomicU8 = AtomicU8::new(OFF);

/// Both sources saw the start
pub static BOTH: AtomicU64 = AtomicU64::new(0);
/// only the kernel sensor saw it (the proc connector lost the message or was too slow)
pub static NEW_ONLY: AtomicU64 = AtomicU64::new(0);
/// only the proc connector saw it (the kernel sensor lost the event, rate limit or ring buffer full)
pub static OLD_ONLY: AtomicU64 = AtomicU64::new(0);
/// the proc connector had no command line (process gone / argv unreadable) but the kernel sensor had one
pub static ARGV_GAIN: AtomicU64 = AtomicU64::new(0);
/// live mode: entries given to the process table instead of an empty one (also those filled in afterwards: `LATE`)
pub static USED: AtomicU64 = AtomicU64::new(0);
/// of those: the kernel event came after the proc connector had already reported the gone process
pub static LATE: AtomicU64 = AtomicU64::new(0);

const WINDOW: Duration = Duration::from_secs(3);
const MAX_PENDING: usize = 4096;

struct K {
    e: Entry,
    at: Instant,
    matched: bool,
}
struct O {
    gone: bool,
    had_cmdline: bool,
    at: Instant,
}
#[derive(Default)]
struct Tab {
    kernel: HashMap<i32, K>,
    old: HashMap<i32, O>,
    last_sweep: Option<Instant>,
}
static TAB: Mutex<Option<Tab>> = Mutex::new(None);

fn with<R>(f: impl FnOnce(&mut Tab) -> R) -> R {
    let mut g = TAB.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(Tab::default))
}

pub fn set_mode(m: u8) {
    MODE.store(m.min(LIVE), Ordering::Relaxed);
    if m == OFF {
        with(|t| *t = Tab::default());
    }
}

pub fn mode() -> u8 {
    MODE.load(Ordering::Relaxed)
}

fn sweep(t: &mut Tab) {
    if t.last_sweep.is_some_and(|x| x.elapsed() < Duration::from_secs(1)) && t.kernel.len() + t.old.len() < MAX_PENDING {
        return;
    }
    t.last_sweep = Some(Instant::now());
    let mut new_only = 0;
    t.kernel.retain(|_, k| {
        if k.at.elapsed() < WINDOW {
            return true;
        }
        if !k.matched {
            new_only += 1;
        }
        false
    });
    let mut old_only = 0;
    t.old.retain(|_, o| {
        if o.at.elapsed() < WINDOW {
            return true;
        }
        old_only += 1;
        false
    });
    NEW_ONLY.fetch_add(new_only, Ordering::Relaxed);
    OLD_ONLY.fetch_add(old_only, Ordering::Relaxed);
    if t.kernel.len() > MAX_PENDING {
        t.kernel.clear();
    }
    if t.old.len() > MAX_PENDING {
        t.old.clear();
    }
}

/// The kernel's event is a program FILE name; the process table wants the program that runs. A relative name, a
/// descriptor path (`/dev/fd/N`, `/proc/..`, `/memfd:`) or a script (the interpreter is what runs) would be wrong or
/// misleading as `exe`: relative and descriptor paths give "" (unknown), a script gives its interpreter.
pub fn program_of(file: &str) -> String {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    if !file.starts_with('/') || file.starts_with("/dev/fd/") || file.starts_with("/proc/") || file.starts_with("/memfd:") {
        return String::new();
    }
    // /proc/<pid>/exe shows the resolved file: so do we (`/bin/true` -> `/usr/bin/true`), as far as the file is still there
    let canon = |p: &str| std::fs::canonicalize(p).map(|c| c.to_string_lossy().into_owned()).unwrap_or_else(|_| p.to_string());
    // never block (a FIFO put in place of the file)
    let Ok(mut f) = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC).open(file) else {
        return file.to_string(); // gone already: the name is all there is
    };
    if !f.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return file.to_string();
    }
    let mut b = [0u8; 128];
    let n = f.read(&mut b).unwrap_or(0);
    if n >= 2 && &b[..2] == b"#!" {
        let line = String::from_utf8_lossy(&b[2..n]);
        let interp = line.trim_start().split(|c: char| c.is_whitespace()).next().unwrap_or("");
        return if interp.starts_with('/') { canon(interp) } else { String::new() };
    }
    canon(file)
}

/// How long the sensor thread waits for the resolution of one program file: a file on a hanging network or FUSE file system
/// would block it for good (open and read cannot be interrupted), and with it the thread that serves the process table
const RESOLVE_WAIT: Duration = Duration::from_millis(250);
type ResolveReq = (String, std::sync::mpsc::SyncSender<String>);

/// A thread that resolves program files (one at a time) and a flag that says it is inside `program_of`
struct Resolver {
    inner: Mutex<Option<(std::sync::mpsc::SyncSender<ResolveReq>, std::sync::Arc<std::sync::atomic::AtomicBool>)>>,
}

static RESOLVER: Resolver = Resolver { inner: Mutex::new(None) };

/// `program_of` in a thread of its own with a time limit (review F5). When the file cannot be read within the limit the
/// name as started is used, and while that request still hangs no new one is sent (one thread at most is ever stuck).
fn program_guarded(file: &str) -> String {
    RESOLVER.resolve(file)
}

impl Resolver {
    fn resolve(&self, file: &str) -> String {
        use std::sync::atomic::Ordering::Relaxed;
        let (tx, busy) = {
            let Ok(mut g) = self.inner.lock() else { return file.to_string() };
            if g.is_none() {
                let (tx, rx) = std::sync::mpsc::sync_channel::<ResolveReq>(2);
                let busy = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let b2 = busy.clone();
                let ok = std::thread::Builder::new()
                    .name("kernelsrc-resolve".into())
                    .spawn(move || {
                        for (f, back) in rx {
                            b2.store(true, Relaxed);
                            #[cfg(test)]
                            if let Some(ms) = f.strip_prefix("/zz-slow/").and_then(|x| x.parse::<u64>().ok()) {
                                std::thread::sleep(Duration::from_millis(ms)); // stands for a hanging file system
                            }
                            let r = program_of(&f);
                            b2.store(false, Relaxed);
                            let _ = back.send(r);
                        }
                    })
                    .is_ok();
                if !ok {
                    return file.to_string();
                }
                *g = Some((tx, busy));
            }
            match g.as_ref() {
                Some((t, b)) => (t.clone(), b.clone()),
                None => return file.to_string(),
            }
        };
        if busy.load(Relaxed) {
            return file.to_string();
        }
        let (back_tx, back_rx) = std::sync::mpsc::sync_channel::<String>(1);
        if tx.try_send((file.to_string(), back_tx)).is_err() {
            return file.to_string();
        }
        back_rx.recv_timeout(RESOLVE_WAIT).unwrap_or_else(|_| file.to_string())
    }
}

/// `program_of` with a short memory: the same program is started over and over (`/bin/true` 18 000 times), and each
/// resolution costs several system calls (measured 19.12.2026: live mode cost ~110 µs per event without it). A file that is
/// replaced within the minute shows the old resolution for that long - it only concerns the program NAME in the table.
fn program_cached(file: &str) -> String {
    static CACHE: Mutex<Option<HashMap<String, (String, Instant)>>> = Mutex::new(None);
    if let Ok(mut g) = CACHE.lock() {
        let m = g.get_or_insert_with(HashMap::new);
        if let Some((p, at)) = m.get(file) {
            if at.elapsed() < Duration::from_secs(60) {
                return p.clone();
            }
        }
        if m.len() >= 512 {
            m.clear();
        }
    }
    let p = program_guarded(file);
    if let Ok(mut g) = CACHE.lock() {
        g.get_or_insert_with(HashMap::new).insert(file.to_string(), (p.clone(), Instant::now()));
    }
    p
}

/// The kernel's entry made fit for the process table: program as it runs, effective user unknown, start unknown
fn finish(mut e: Entry, gone: bool) -> Entry {
    e.exe = program_cached(&e.exe);
    e.euid = None;
    e.start = None;
    if gone {
        e.exited = Some(Instant::now());
    }
    e
}

/// A process start seen by the kernel sensor (called by the sensor thread). `e.cmdline` is NOT redacted yet.
/// Live mode, the proc connector was FASTER and found the process already gone (its table entry is empty): the kernel's
/// event arrives a moment later (helper cycle, pipe) and fills that entry now.
pub fn feed_exec(e: Entry) {
    if mode() == OFF {
        return;
    }
    let mut late: Option<Entry> = None;
    with(|t| {
        sweep(t);
        let pid = e.pid;
        if let Some(o) = t.old.remove(&pid) {
            BOTH.fetch_add(1, Ordering::Relaxed);
            if (o.gone || !o.had_cmdline) && !e.cmdline.is_empty() {
                ARGV_GAIN.fetch_add(1, Ordering::Relaxed);
                if mode() == LIVE && o.gone {
                    late = Some(e.clone());
                }
            }
            t.kernel.insert(pid, K { e, at: Instant::now(), matched: true });
        } else {
            t.kernel.insert(pid, K { e, at: Instant::now(), matched: false });
        }
    });
    if let Some(mut k) = late {
        k.cmdline = crate::redact::redact_text(&k.cmdline);
        if crate::proctable::fill_gone(finish(k, true)) {
            USED.fetch_add(1, Ordering::Relaxed);
            LATE.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// The proc connector reported a process start (called from `proctable::on_exec`). `gone` = the process had already
/// ended when it was read. Returns the kernel's entry when the table should use it (live mode, process gone).
pub fn old_exec(pid: i32, gone: bool, had_cmdline: bool) -> Option<Entry> {
    if mode() == OFF {
        return None;
    }
    with(|t| {
        sweep(t);
        let live = mode() == LIVE;
        if let Some(k) = t.kernel.get_mut(&pid) {
            if !k.matched && k.at.elapsed() < WINDOW {
                k.matched = true;
                BOTH.fetch_add(1, Ordering::Relaxed);
                if (gone || !had_cmdline) && !k.e.cmdline.is_empty() {
                    ARGV_GAIN.fetch_add(1, Ordering::Relaxed);
                    if live && gone {
                        USED.fetch_add(1, Ordering::Relaxed);
                        // the command line is kept as it came from the kernel (cheap) and redacted only when it leaves here
                        let mut e = k.e.clone();
                        e.cmdline = crate::redact::redact_text(&e.cmdline);
                        return Some(finish(e, true));
                    }
                }
                return None;
            }
        }
        t.old.insert(pid, O { gone, had_cmdline, at: Instant::now() });
        None
    })
}

pub fn counters() -> [u64; 6] {
    [BOTH.load(Ordering::Relaxed), NEW_ONLY.load(Ordering::Relaxed), OLD_ONLY.load(Ordering::Relaxed), ARGV_GAIN.load(Ordering::Relaxed), USED.load(Ordering::Relaxed), LATE.load(Ordering::Relaxed)]
}

/// Sweep pending entries without a new event (called by the sensor thread once a second)
pub fn tick() {
    if mode() != OFF {
        with(sweep);
    }
}

#[cfg(test)]
pub fn reset_for_test() {
    for c in [&BOTH, &NEW_ONLY, &OLD_ONLY, &ARGV_GAIN, &USED, &LATE] {
        c.store(0, Ordering::Relaxed);
    }
    with(|t| *t = Tab::default());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as M;
    // the module state is global: run these tests one at a time
    static LOCK: M<()> = M::new(());

    fn ent(pid: i32, cmd: &str) -> Entry {
        Entry { pid, ppid: 1, comm: "x".into(), exe: "/bin/x".into(), cmdline: cmd.into(), ..Default::default() }
    }

    #[test]
    fn off_changes_nothing() {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_mode(OFF);
        reset_for_test();
        feed_exec(ent(5, "a b"));
        assert!(old_exec(5, true, false).is_none());
        assert_eq!(counters(), [0; 6]);
    }

    #[test]
    fn shadow_counts_but_never_returns_an_entry() {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_mode(SHADOW);
        reset_for_test();
        feed_exec(ent(10, "auditctl -D"));
        // the proc connector came too late: process gone, no command line
        assert!(old_exec(10, true, false).is_none());
        // other order
        assert!(old_exec(11, false, true).is_none());
        feed_exec(ent(11, "ls -l"));
        let c = counters();
        assert_eq!((c[0], c[3], c[4]), (2, 1, 0), "both=2 argv_gain=1 used=0");
        set_mode(OFF);
    }

    #[test]
    fn live_hands_over_the_entry_only_for_gone_processes() {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_mode(LIVE);
        reset_for_test();
        feed_exec(ent(20, "insmod /tmp/x.ko"));
        let e = old_exec(20, true, false).expect("kernel entry");
        assert_eq!(e.cmdline, "insmod /tmp/x.ko");
        // a process that could be read is not replaced
        feed_exec(ent(21, "ls"));
        assert!(old_exec(21, false, true).is_none());
        assert_eq!(counters()[4], 1);
        set_mode(OFF);
    }

    #[test]
    fn unmatched_entries_count_as_new_only_and_old_only() {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_mode(SHADOW);
        reset_for_test();
        feed_exec(ent(30, "a"));
        old_exec(31, false, true);
        // age the entries
        with(|t| {
            for k in t.kernel.values_mut() {
                k.at -= Duration::from_secs(10);
            }
            for o in t.old.values_mut() {
                o.at -= Duration::from_secs(10);
            }
            t.last_sweep = None;
        });
        tick();
        let c = counters();
        assert_eq!((c[1], c[2]), (1, 1));
        set_mode(OFF);
    }

    /// M5: the order connector first, kernel later is the common one (the helper reports every 20-100 ms): the empty entry
    /// of the process table is filled when the kernel event arrives - with honest fields
    #[test]
    fn live_fills_the_empty_entry_when_the_kernel_event_comes_after_the_connector() {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_mode(LIVE);
        reset_for_test();
        // what `proctable::on_exec` leaves for a process that was gone when it was read
        crate::proctable::insert(Entry { pid: 931_001, ppid: 77, comm: "sh".into(), ..Default::default() });
        assert!(old_exec(931_001, true, false).is_none());
        let mut k = ent(931_001, "insmod /tmp/x.ko --password=hunter2hunter2");
        k.ppid = 77;
        k.exe = "/sbin/insmod".into();
        k.uid = Some(1000);
        k.euid = Some(1000);
        feed_exec(k);
        let got = crate::proctable::get(931_001, None).expect("entry");
        assert!(got.cmdline.starts_with("insmod /tmp/x.ko") && !got.cmdline.contains("hunter2hunter2"), "{got:?}");
        assert_eq!((got.comm.as_str(), got.uid), ("x", Some(1000)));
        assert_eq!(got.euid, None, "the effective user is not in the kernel event: unknown, not a copy of the real user");
        assert!(got.exited.is_some() && got.start.is_none());
        let c = counters();
        assert_eq!((c[4], c[5]), (1, 1), "used and late");
        // an entry that was read from /proc is never replaced
        crate::proctable::insert(Entry { pid: 931_002, ppid: 77, comm: "ls".into(), exe: "/bin/ls".into(), cmdline: "ls".into(), ..Default::default() });
        assert!(!crate::proctable::fill_gone(Entry { pid: 931_002, ppid: 77, cmdline: "other".into(), ..Default::default() }));
        // another parent: a different process that got the PID
        crate::proctable::insert(Entry { pid: 931_003, ppid: 5, ..Default::default() });
        assert!(!crate::proctable::fill_gone(Entry { pid: 931_003, ppid: 77, cmdline: "other".into(), ..Default::default() }));
        set_mode(OFF);
    }

    #[test]
    fn shadow_never_fills_the_table() {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_mode(SHADOW);
        reset_for_test();
        crate::proctable::insert(Entry { pid: 931_011, ppid: 77, comm: "sh".into(), ..Default::default() });
        assert!(old_exec(931_011, true, false).is_none());
        feed_exec(ent(931_011, "insmod x"));
        assert!(crate::proctable::get(931_011, None).unwrap().cmdline.is_empty());
        assert_eq!(counters()[4], 0);
        set_mode(OFF);
    }

    /// F5: a file on a hanging file system must not block the sensor thread; later requests work again when it returns
    #[test]
    fn a_hanging_file_system_does_not_block_the_resolution() {
        let r = Resolver { inner: Mutex::new(None) }; // an instance of its own: other tests resolve through the global one
        let program_guarded = |f: &str| r.resolve(f);
        let t0 = Instant::now();
        // the stand-in for the hanging read takes 1.5 s; the caller gets the name as started after 250 ms
        assert_eq!(program_guarded("/zz-slow/1500"), "/zz-slow/1500");
        assert!(t0.elapsed() < Duration::from_millis(1200), "{:?}", t0.elapsed());
        // while it hangs, nothing new is sent and nothing waits
        let t1 = Instant::now();
        assert_eq!(program_guarded("/usr/bin/env"), "/usr/bin/env");
        assert!(t1.elapsed() < Duration::from_millis(100), "{:?}", t1.elapsed());
        // it returns: resolution works again
        std::thread::sleep(Duration::from_millis(1700));
        assert_eq!(program_guarded("/nonexistent/zzz"), "/nonexistent/zzz");
        assert!(!program_guarded("/bin/sh").is_empty());
    }

    /// M5: `exe` of the kernel event is a file name as it was started: relative, descriptor and script cases must not end
    /// up as a wrong `exe` in the table
    #[test]
    fn program_of_handles_relative_descriptor_script_and_fifo() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(program_of("./a.sh"), "");
        assert_eq!(program_of("a"), "");
        assert_eq!(program_of("/dev/fd/3"), "");
        assert_eq!(program_of("/proc/self/fd/5"), "");
        assert_eq!(program_of("/memfd:x (deleted)"), "");
        let bin = d.path().join("prog");
        std::fs::write(&bin, b"\x7fELF....").unwrap();
        assert_eq!(program_of(bin.to_str().unwrap()), std::fs::canonicalize(&bin).unwrap().to_str().unwrap());
        let sh = d.path().join("run.sh");
        std::fs::write(&sh, b"#!/bin/bash -e\necho hi\n").unwrap();
        assert_eq!(program_of(sh.to_str().unwrap()), std::fs::canonicalize("/bin/bash").unwrap().to_str().unwrap());
        let env = d.path().join("env.sh");
        std::fs::write(&env, b"#!/usr/bin/env python3\n").unwrap();
        assert_eq!(program_of(env.to_str().unwrap()), std::fs::canonicalize("/usr/bin/env").unwrap().to_str().unwrap());
        let rel = d.path().join("rel.sh");
        std::fs::write(&rel, b"#!sh\n").unwrap();
        assert_eq!(program_of(rel.to_str().unwrap()), "");
        // gone: the name is all there is
        assert_eq!(program_of("/nonexistent/zzz"), "/nonexistent/zzz");
        // a FIFO in the place of the file must not block the sensor
        let fifo = d.path().join("fifo");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let p = fifo.to_str().unwrap().to_string();
        std::thread::spawn(move || {
            let _ = tx.send(program_of(&p));
        });
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).expect("must not block"), fifo.to_str().unwrap());
    }
}
