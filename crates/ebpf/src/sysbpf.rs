//! Active probe (stage E0): tries a few `bpf(2)` calls with minimal objects – create a map, load a two-instruction
//! program, load a minimal BTF – and NEVER attaches anything.
//!
//! Rules:
//! * the calls run only in a child process (`fork`) with a time limit, low priority, no core dump and resource limits;
//!   the parent only reads a fixed result from a pipe,
//! * the child does not allocate (only the raw system call, `write`, `_exit`),
//! * every failure (error number, time out, crash of the child) is a result, never an error of the agent,
//! * no new dependency: raw `libc::syscall`.

use std::time::{Duration, Instant};

/// Number of steps and their meaning (index into [`Steps::r`])
pub const MAP_ARRAY: usize = 0;
pub const PROG_SOCKET: usize = 1;
pub const PROG_TRACEPOINT: usize = 2;
pub const PROG_RAW_TP: usize = 3;
pub const PROG_KPROBE: usize = 4;
pub const MAP_RINGBUF: usize = 5;
pub const MAP_PERF: usize = 6;
pub const BTF_LOAD: usize = 7;
pub const N_STEPS: usize = 8;
pub const STEP_NAMES: [&str; N_STEPS] = ["map_array", "prog_socket_filter", "prog_tracepoint", "prog_raw_tracepoint", "prog_kprobe", "map_ringbuf", "map_perf_event_array", "btf_load"];

/// Result of every step: 0 = worked, > 0 = error number, -1 = not tried
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Steps {
    pub r: [i32; N_STEPS],
}

impl Default for Steps {
    fn default() -> Self {
        Steps { r: [-1; N_STEPS] }
    }
}

impl Steps {
    pub fn ok(&self, i: usize) -> bool {
        self.r[i] == 0
    }
    pub fn tried(&self, i: usize) -> bool {
        self.r[i] != -1
    }
}

const MAGIC: u32 = 0x7479_6531; // "tye1"
const WIRE: usize = 4 + N_STEPS * 4;

fn encode(s: &Steps) -> [u8; WIRE] {
    let mut b = [0u8; WIRE];
    b[..4].copy_from_slice(&MAGIC.to_le_bytes());
    for (i, v) in s.r.iter().enumerate() {
        b[4 + i * 4..8 + i * 4].copy_from_slice(&v.to_le_bytes());
    }
    b
}

fn decode(b: &[u8]) -> Option<Steps> {
    if b.len() != WIRE || b[..4] != MAGIC.to_le_bytes() {
        return None;
    }
    let mut s = Steps::default();
    for i in 0..N_STEPS {
        s.r[i] = i32::from_le_bytes(b[4 + i * 4..8 + i * 4].try_into().ok()?);
    }
    Some(s)
}

/// The system call, replaceable in tests
pub trait BpfSys {
    /// 0 or a file descriptor on success, `-errno` on failure
    fn bpf(&self, cmd: u32, attr: &mut [u8; 128]) -> i32;
    fn close(&self, fd: i32);
}

/// The real `bpf(2)`
pub struct RealBpf;

#[cfg(target_os = "linux")]
impl BpfSys for RealBpf {
    fn bpf(&self, cmd: u32, attr: &mut [u8; 128]) -> i32 {
        // SAFETY: attr is a valid, writable buffer of the stated size; the kernel only reads/writes inside it
        let r = unsafe { libc::syscall(libc::SYS_bpf, cmd as libc::c_long, attr.as_mut_ptr(), attr.len() as libc::c_long) };
        if r < 0 {
            -(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL))
        } else {
            r as i32
        }
    }
    fn close(&self, fd: i32) {
        if fd >= 0 {
            // SAFETY: closing a descriptor we got from the kernel
            unsafe { libc::close(fd) };
        }
    }
}

#[cfg(not(target_os = "linux"))]
impl BpfSys for RealBpf {
    fn bpf(&self, _cmd: u32, _attr: &mut [u8; 128]) -> i32 {
        -38 // ENOSYS
    }
    fn close(&self, _fd: i32) {}
}

const BPF_MAP_CREATE: u32 = 0;
const BPF_PROG_LOAD: u32 = 5;
const BPF_BTF_LOAD: u32 = 18;
const MT_ARRAY: u32 = 2;
const MT_PERF_EVENT_ARRAY: u32 = 4;
const MT_RINGBUF: u32 = 27;
const PT_SOCKET_FILTER: u32 = 1;
const PT_KPROBE: u32 = 2;
const PT_TRACEPOINT: u32 = 5;
const PT_RAW_TRACEPOINT: u32 = 17;

/// `r0 = 0; exit` (two eBPF instructions of 8 bytes)
const INSNS: [u8; 16] = [0xb7, 0, 0, 0, 0, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0];
const LICENSE: [u8; 4] = *b"GPL\0";
/// minimal BTF: header (24 B) + one `int` type (16 B) + strings "\0int\0" (5 B)
const BTF: [u8; 45] = [
    0x9f, 0xeb, 1, 0, 24, 0, 0, 0, // magic, version, flags, hdr_len
    0, 0, 0, 0, 16, 0, 0, 0, // type_off, type_len
    16, 0, 0, 0, 5, 0, 0, 0, // str_off, str_len
    1, 0, 0, 0, 0, 0, 0, 1, 4, 0, 0, 0, 32, 0, 0, 1, // name_off=1, info=(INT<<24), size=4, int data (signed, 32 bit)
    0, b'i', b'n', b't', 0,
];

fn put32(a: &mut [u8; 128], off: usize, v: u32) {
    a[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(a: &mut [u8; 128], off: usize, v: u64) {
    a[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn map_create(sys: &dyn BpfSys, ty: u32, key: u32, val: u32, max: u32) -> i32 {
    let mut a = [0u8; 128];
    put32(&mut a, 0, ty);
    put32(&mut a, 4, key);
    put32(&mut a, 8, val);
    put32(&mut a, 12, max);
    let r = sys.bpf(BPF_MAP_CREATE, &mut a);
    if r >= 0 {
        sys.close(r);
        0
    } else {
        -r
    }
}

fn prog_load(sys: &dyn BpfSys, ty: u32, kver: u32) -> i32 {
    let mut a = [0u8; 128];
    put32(&mut a, 0, ty);
    put32(&mut a, 4, 2); // insn_cnt
    put64(&mut a, 8, INSNS.as_ptr() as u64);
    put64(&mut a, 16, LICENSE.as_ptr() as u64);
    put32(&mut a, 40, kver); // kern_version: only checked for kprobe programs of kernels < 5.0
    let r = sys.bpf(BPF_PROG_LOAD, &mut a);
    if r >= 0 {
        sys.close(r);
        0
    } else {
        -r
    }
}

fn btf_load(sys: &dyn BpfSys) -> i32 {
    let mut a = [0u8; 128];
    put64(&mut a, 0, BTF.as_ptr() as u64);
    put32(&mut a, 16, BTF.len() as u32);
    let r = sys.bpf(BPF_BTF_LOAD, &mut a);
    if r >= 0 {
        sys.close(r);
        0
    } else {
        -r
    }
}

/// All steps in order. Stops early when the system call is missing or forbidden (the later steps would only repeat it).
/// `kver` = LINUX_VERSION_CODE of the running kernel (only needed for kprobe programs on kernels < 5.0).
pub fn run_steps(sys: &dyn BpfSys, kver: u32) -> Steps {
    let mut s = Steps::default();
    s.r[MAP_ARRAY] = map_create(sys, MT_ARRAY, 4, 4, 1);
    if matches!(s.r[MAP_ARRAY], e if e == 38 || e == 1 || e == 13) {
        return s; // ENOSYS / EPERM / EACCES
    }
    s.r[PROG_SOCKET] = prog_load(sys, PT_SOCKET_FILTER, 0);
    if s.r[PROG_SOCKET] == 0 {
        s.r[PROG_TRACEPOINT] = prog_load(sys, PT_TRACEPOINT, 0);
        s.r[PROG_RAW_TP] = prog_load(sys, PT_RAW_TRACEPOINT, 0);
        s.r[PROG_KPROBE] = prog_load(sys, PT_KPROBE, kver);
    }
    s.r[MAP_RINGBUF] = map_create(sys, MT_RINGBUF, 0, 0, 4096);
    s.r[MAP_PERF] = map_create(sys, MT_PERF_EVENT_ARRAY, 4, 4, 1);
    s.r[BTF_LOAD] = btf_load(sys);
    s
}

/// How the child ended
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Done(Steps),
    /// no answer within the time limit (child was killed)
    Timeout,
    /// the child died from this signal (31 = SIGSYS: forbidden by seccomp with the kill action)
    Killed(i32),
    /// no (complete) answer, other reason (fork or pipe failed, child ended with an error)
    Failed(String),
}

/// Run `child` in a child process and fetch its result. `child` must not allocate (it runs after `fork` in a program
/// with several threads) – the real steps do not; tests may use more.
#[cfg(target_os = "linux")]
pub fn in_child(timeout: Duration, child: impl FnOnce() -> Steps) -> Outcome {
    let mut fds = [0i32; 2];
    // SAFETY: plain system calls on local variables
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Outcome::Failed("pipe".into());
    }
    let (rd, wr) = (fds[0], fds[1]);
    // SAFETY: fork; the child only runs `child`, writes and calls _exit (never returns into the caller)
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        unsafe {
            libc::close(rd);
            libc::close(wr);
        }
        return Outcome::Failed("fork".into());
    }
    if pid == 0 {
        // --- child ---
        unsafe {
            libc::close(rd);
            libc::setpriority(libc::PRIO_PROCESS, 0, 19);
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
            let lim = |res, soft: u64| {
                let l = libc::rlimit { rlim_cur: soft as libc::rlim_t, rlim_max: soft as libc::rlim_t };
                libc::setrlimit(res, &l);
            };
            lim(libc::RLIMIT_CORE, 0);
            lim(libc::RLIMIT_CPU, (timeout.as_secs() + 2).max(2)); // CPU seconds (SIGXCPU/SIGKILL), the parent kills earlier by wall clock
            lim(libc::RLIMIT_FSIZE, 0);
            libc::alarm((timeout.as_secs() + 3) as u32); // last resort if the parent is gone
        }
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(child));
        let code = match r {
            Ok(steps) => {
                let b = encode(&steps);
                // SAFETY: b is a valid buffer
                let n = unsafe { libc::write(wr, b.as_ptr() as *const libc::c_void, b.len()) };
                if n as usize == b.len() {
                    0
                } else {
                    71
                }
            }
            Err(_) => 70,
        };
        unsafe { libc::_exit(code) };
    }
    // --- parent ---
    unsafe { libc::close(wr) };
    let start = Instant::now();
    let mut buf = [0u8; WIRE];
    let mut got = 0usize;
    let mut timed_out = false;
    while got < WIRE {
        let left = timeout.saturating_sub(start.elapsed());
        if left.is_zero() {
            timed_out = true;
            break;
        }
        let mut p = libc::pollfd { fd: rd, events: libc::POLLIN, revents: 0 };
        // SAFETY: p is one valid pollfd
        let n = unsafe { libc::poll(&mut p, 1, left.as_millis().min(i32::MAX as u128) as i32) };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if n == 0 {
            timed_out = true;
            break;
        }
        // SAFETY: reading into the rest of buf
        let k = unsafe { libc::read(rd, buf.as_mut_ptr().add(got) as *mut libc::c_void, WIRE - got) };
        if k <= 0 {
            break; // end of file (child ended) or error
        }
        got += k as usize;
    }
    unsafe { libc::close(rd) };
    if timed_out {
        // SAFETY: the child is ours
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
    // collect the child: a few short tries; a child stuck in the kernel (D state) is left alone rather than waited for
    let mut status = 0i32;
    let mut reaped = false;
    let mut echild = false;
    for _ in 0..100 {
        // SAFETY: waitpid on our child
        let w = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if w == pid {
            reaped = true;
            break;
        }
        if w < 0 {
            echild = true; // SIGCHLD ignored by the process: the system already collected it
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    if timed_out {
        return Outcome::Timeout;
    }
    if got == WIRE {
        return decode(&buf).map(Outcome::Done).unwrap_or_else(|| Outcome::Failed("bad answer".into()));
    }
    if reaped && libc::WIFSIGNALED(status) {
        return Outcome::Killed(libc::WTERMSIG(status));
    }
    if reaped && libc::WIFEXITED(status) {
        return Outcome::Failed(format!("child ended with {}", libc::WEXITSTATUS(status)));
    }
    Outcome::Failed(if echild { "no answer".into() } else { "child did not end".into() })
}

#[cfg(not(target_os = "linux"))]
pub fn in_child(_timeout: Duration, _child: impl FnOnce() -> Steps) -> Outcome {
    Outcome::Failed("not linux".into())
}

/// The real active probe: all steps in a child process
pub fn probe(timeout: Duration, kver: u32) -> Outcome {
    in_child(timeout, move || run_steps(&RealBpf, kver))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// scripted answers: (cmd, type) -> result; default success with fd 100
    struct Mock {
        script: Vec<(u32, u32, i32)>,
        calls: RefCell<Vec<(u32, u32)>>,
        closed: RefCell<u32>,
    }
    impl Mock {
        fn new(script: Vec<(u32, u32, i32)>) -> Self {
            Mock { script, calls: RefCell::new(vec![]), closed: RefCell::new(0) }
        }
    }
    impl BpfSys for Mock {
        fn bpf(&self, cmd: u32, attr: &mut [u8; 128]) -> i32 {
            let ty = u32::from_le_bytes(attr[0..4].try_into().unwrap());
            self.calls.borrow_mut().push((cmd, if cmd == BPF_BTF_LOAD { 0 } else { ty }));
            for (c, t, r) in &self.script {
                if *c == cmd && (*t == ty || *t == u32::MAX) {
                    return *r;
                }
            }
            100
        }
        fn close(&self, _fd: i32) {
            *self.closed.borrow_mut() += 1;
        }
    }

    #[test]
    fn all_steps_succeed_and_every_fd_is_closed() {
        let m = Mock::new(vec![]);
        let s = run_steps(&m, 0);
        assert!((0..N_STEPS).all(|i| s.ok(i)), "{s:?}");
        assert_eq!(*m.closed.borrow() as usize, N_STEPS);
        // never attaches: only MAP_CREATE (0), PROG_LOAD (5), BTF_LOAD (18)
        assert!(m.calls.borrow().iter().all(|(c, _)| matches!(*c, 0 | 5 | 18)));
    }

    #[test]
    fn eperm_on_first_step_stops_at_once() {
        let m = Mock::new(vec![(BPF_MAP_CREATE, u32::MAX, -1)]);
        let s = run_steps(&m, 0);
        assert_eq!(s.r[MAP_ARRAY], 1);
        assert!(!s.tried(PROG_SOCKET) && !s.tried(BTF_LOAD));
        assert_eq!(m.calls.borrow().len(), 1);
    }

    #[test]
    fn enosys_is_remembered() {
        let m = Mock::new(vec![(BPF_MAP_CREATE, u32::MAX, -38)]);
        assert_eq!(run_steps(&m, 0).r[MAP_ARRAY], 38);
    }

    #[test]
    fn einval_for_single_types_keeps_going() {
        let m = Mock::new(vec![(BPF_MAP_CREATE, MT_RINGBUF, -22), (BPF_PROG_LOAD, PT_KPROBE, -22), (BPF_BTF_LOAD, u32::MAX, -22)]);
        let s = run_steps(&m, 0);
        assert!(s.ok(MAP_ARRAY) && s.ok(PROG_SOCKET) && s.ok(PROG_TRACEPOINT) && s.ok(MAP_PERF));
        assert_eq!((s.r[MAP_RINGBUF], s.r[PROG_KPROBE], s.r[BTF_LOAD]), (22, 22, 22));
    }

    #[test]
    fn no_socket_filter_means_no_further_programs() {
        let m = Mock::new(vec![(BPF_PROG_LOAD, PT_SOCKET_FILTER, -22)]);
        let s = run_steps(&m, 0);
        assert!(!s.tried(PROG_TRACEPOINT) && s.tried(MAP_RINGBUF));
    }

    #[test]
    fn wire_format_round_trips_and_rejects_garbage() {
        let mut s = Steps::default();
        s.r[2] = 13;
        s.r[0] = 0;
        assert_eq!(decode(&encode(&s)), Some(s));
        assert_eq!(decode(&[0u8; WIRE]), None);
        assert_eq!(decode(&[1, 2, 3]), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn child_returns_the_result() {
        let o = in_child(Duration::from_secs(5), || {
            let mut s = Steps::default();
            s.r[0] = 0;
            s.r[1] = 22;
            s
        });
        match o {
            Outcome::Done(s) => assert_eq!((s.r[0], s.r[1]), (0, 22)),
            other => panic!("{other:?}"),
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hanging_child_is_killed_after_the_time_limit() {
        let t = Instant::now();
        let o = in_child(Duration::from_millis(300), || loop {
            std::thread::sleep(Duration::from_millis(50));
        });
        assert_eq!(o, Outcome::Timeout);
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn crashing_child_is_a_result_not_a_crash() {
        let o = in_child(Duration::from_secs(5), || {
            // SAFETY: deliberately ends the child with a signal
            unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
            Steps::default()
        });
        assert_eq!(o, Outcome::Killed(libc::SIGKILL));
        let o = in_child(Duration::from_secs(5), || -> Steps { panic!("boom") });
        assert!(matches!(o, Outcome::Failed(ref m) if m.contains("70")), "{o:?}");
        let o = in_child(Duration::from_secs(5), || {
            unsafe { libc::raise(libc::SIGSYS) };
            Steps::default()
        });
        assert_eq!(o, Outcome::Killed(libc::SIGSYS));
    }

    /// Integration run (only by hand: `cargo test -p tyrosd-ebpf -- --ignored --nocapture`, in a privileged container for a real answer):
    /// 1000 real probes - no hang, no failure, durations and memory are printed.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore]
    fn stress_1000_real_probes() {
        let rss = || {
            std::fs::read_to_string("/proc/self/status").unwrap().lines().find(|l| l.starts_with("VmHWM:")).map(|l| l.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap()).unwrap()
        };
        let before = rss();
        let (mut worst, mut total, mut other) = (Duration::ZERO, Duration::ZERO, 0);
        let mut last = None;
        for _ in 0..1000 {
            let t = Instant::now();
            let o = probe(Duration::from_secs(2), 0);
            let d = t.elapsed();
            worst = worst.max(d);
            total += d;
            match o {
                Outcome::Done(s) => last = Some(s),
                Outcome::Killed(_) => {}
                _ => other += 1,
            }
        }
        println!("STRESS runs=1000 other_outcomes={other} avg_ms={:.2} worst_ms={} rss_before_kb={before} rss_after_kb={} last={last:?}", total.as_secs_f64() * 1000.0 / 1000.0, worst.as_millis(), rss());
        assert_eq!(other, 0, "hang or failure");
        assert!(worst < Duration::from_secs(2));
    }

    /// real system call in this environment: whatever the answer, it is a clean one (EPERM/ENOSYS/EINVAL/OK)
    #[cfg(target_os = "linux")]
    #[test]
    fn real_probe_gives_a_clean_answer() {
        match probe(Duration::from_secs(5), 0) {
            Outcome::Done(s) => assert!(s.tried(MAP_ARRAY)),
            // a seccomp filter with the kill action is a clean answer as well
            Outcome::Killed(_) => {}
            other => panic!("{other:?}"),
        }
    }
}
