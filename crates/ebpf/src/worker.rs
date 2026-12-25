//! The sensor helper (`tyrosecd ebpf-worker`, a child process of the agent): loads the BPF object with aya, attaches the
//! programs of the requested sensor groups, reads the ring buffer in batches and forwards the raw bytes to the agent
//! over stdout. It parses nothing and decides nothing.
//!
//! Safety properties (all tested): programs hang on file descriptors of this process only (no pinning), so when the
//! helper or the agent dies the kernel removes every program; the helper ends by itself when its parent disappears
//! (PDEATHSIG + PID check); it runs at low priority, is not dumpable, is the first target of the OOM killer and has no
//! core dump. A failing program never ends the others; a failing load ends only the helper, with a reason.

use crate::wire::*;
use aya::maps::{Array, PerCpuArray, RingBuf};
use aya::programs::{BtfTracePoint, KProbe, TracePoint};
use aya::{Btf, EbpfLoader};
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

static OBJ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/tyrosd.bpf.o"));
static TERM: AtomicBool = AtomicBool::new(false);

/// Size of the embedded object (0 = this build has no eBPF sensors)
pub fn object_bytes() -> usize {
    OBJ.len()
}

/// `struct config` of the kernel side
#[repr(C)]
#[derive(Clone, Copy)]
struct CfgMap {
    limit: [u32; 4],
    self_tgid: u32,
    udp_interval_s: u32,
}
// SAFETY: plain integers, no padding
unsafe impl aya::Pod for CfgMap {}

#[derive(Clone, Copy)]
enum Prog {
    Btf(&'static str),
    KProbe(&'static str),
    Tp(&'static str, &'static str),
}

/// (program name in the object, hook, sensor group)
const PROGRAMS: &[(&str, Prog, &str)] = &[
    ("ty_exec", Prog::Btf("sched_process_exec"), "exec"),
    ("ty_exit", Prog::Btf("sched_process_exit"), "exec"),
    ("ty_state", Prog::Btf("inet_sock_set_state"), "net"),
    ("ty_accept", Prog::KProbe("inet_csk_accept"), "net"),
    ("ty_udp4", Prog::KProbe("udp_sendmsg"), "udp"),
    ("ty_udp6", Prog::KProbe("udpv6_sendmsg"), "udp"),
    ("ty_initmod", Prog::Tp("syscalls", "sys_enter_init_module"), "integrity"),
    ("ty_finitmod", Prog::Tp("syscalls", "sys_enter_finit_module"), "integrity"),
    ("ty_delmod", Prog::Tp("syscalls", "sys_enter_delete_module"), "integrity"),
    ("ty_bpf", Prog::Tp("syscalls", "sys_enter_bpf"), "integrity"),
    ("ty_memfd", Prog::Tp("syscalls", "sys_enter_memfd_create"), "integrity"),
];

/// Programs without which a requested group is useless: if one of them cannot be loaded or attached (verifier, missing
/// symbol) the helper ends with `attach_failed` instead of running half a sensor. The others are optional (IPv6 off,
/// a tracepoint the kernel does not have).
const REQUIRED: &[&str] = &["ty_exec", "ty_state", "ty_udp4"];

extern "C" fn on_term(_: libc::c_int) {
    TERM.store(true, Ordering::Relaxed);
}

fn harden(parent: u32) {
    // SAFETY: plain system calls with checked/ignored results; nothing here can make the helper worse than before
    unsafe {
        libc::setpriority(libc::PRIO_PROCESS, 0, 10);
        let mut sp: libc::sched_param = std::mem::zeroed(); // (musl has more fields than glibc: no struct literal)
        sp.sched_priority = 0;
        libc::sched_setscheduler(0, libc::SCHED_BATCH, &sp);
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &none);
        // maps are counted against RLIMIT_MEMLOCK before kernel 5.11
        let all = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
        libc::setrlimit(libc::RLIMIT_MEMLOCK, &all);
        libc::signal(libc::SIGTERM, on_term as *const () as usize);
        libc::signal(libc::SIGINT, on_term as *const () as usize);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        if parent != 0 && libc::getppid() as u32 != parent {
            libc::_exit(0); // parent already gone (race between fork and PDEATHSIG)
        }
    }
    // First victim of the OOM killer, on purpose (checked in the review F3): under memory pressure the host's services come
    // before the sensors. Being killed costs nothing but a restart; since the supervisor pauses with a growing delay instead
    // of switching off for good, a user who produces memory pressure cannot end the sensors with it.
    let _ = std::fs::write("/proc/self/oom_score_adj", "800");
}

fn rss_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmRSS:")).and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok())))
        .unwrap_or(0)
}

fn cpu_ms() -> u64 {
    // SAFETY: getrusage fills the struct
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    let ms = |t: libc::timeval| t.tv_sec as u64 * 1000 + t.tv_usec as u64 / 1000;
    ms(ru.ru_utime) + ms(ru.ru_stime)
}

fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease").map(|s| s.trim().to_string()).unwrap_or_default()
}

fn send<W: Write>(out: &mut W, ty: u8, v: &impl serde::Serialize) -> bool {
    match serde_json::to_vec(v) {
        Ok(b) => write_frame(out, ty, &b).is_ok(),
        Err(_) => false,
    }
}

fn fatal<W: Write>(out: &mut W, reason: &str, detail: impl std::fmt::Display) -> i32 {
    let _ = send(out, T_FATAL, &Fatal { reason: reason.into(), detail: detail.to_string().chars().take(2000).collect() });
    2
}

fn attach(bpf: &mut aya::Ebpf, btf: &Btf, name: &str, hook: Prog) -> Result<(), String> {
    let e = |x: &dyn std::fmt::Display| x.to_string();
    let p = bpf.program_mut(name).ok_or_else(|| "program missing in the object".to_string())?;
    match hook {
        Prog::Btf(tp) => {
            let p: &mut BtfTracePoint = p.try_into().map_err(|x| e(&x))?;
            p.load(tp, btf).map_err(|x| format!("load: {x}"))?;
            p.attach().map(|_| ()).map_err(|x| format!("attach: {x}"))
        }
        Prog::KProbe(sym) => {
            let p: &mut KProbe = p.try_into().map_err(|x| e(&x))?;
            p.load().map_err(|x| format!("load: {x}"))?;
            p.attach(sym, 0).map(|_| ()).map_err(|x| format!("attach: {x}"))
        }
        Prog::Tp(cat, n) => {
            let p: &mut TracePoint = p.try_into().map_err(|x| e(&x))?;
            p.load().map_err(|x| format!("load: {x}"))?;
            p.attach(cat, n).map(|_| ()).map_err(|x| format!("attach: {x}"))
        }
    }
}

/// Runs the helper until the agent ends it. Returns the process exit code (0 = clean end).
pub fn run(cfg: WorkerCfg) -> i32 {
    let mut out = std::io::stdout().lock();
    if !cfg.sane() {
        return fatal(&mut out, "bad_config", "invalid helper configuration");
    }
    harden(cfg.parent_pid);
    if cfg.inject == "reject" {
        return fatal(&mut out, "load_rejected", "injected: verifier rejected the program");
    }
    // lab builds: `inject = "obj:<path>"` loads another object (a deliberately wrong one for the verifier tests)
    #[cfg(feature = "lab")]
    let lab_obj: Option<Vec<u8>> = cfg.inject.strip_prefix("obj:").and_then(|p| std::fs::read(p).ok());
    #[cfg(feature = "lab")]
    let obj: &[u8] = lab_obj.as_deref().unwrap_or(OBJ);
    #[cfg(not(feature = "lab"))]
    let obj: &[u8] = OBJ;
    if obj.is_empty() {
        return fatal(&mut out, "no_object", "this build contains no eBPF object");
    }
    let btf = match Btf::from_sys_fs() {
        Ok(b) => b,
        Err(e) => return fatal(&mut out, "no_btf", e),
    };
    let mut bpf = match EbpfLoader::new().btf(&btf).map_max_entries("rb", cfg.ring_kb * 1024).load(obj) {
        Ok(b) => b,
        Err(e) => return fatal(&mut out, "load_rejected", format!("{e:#}")),
    };
    // configuration map: limits per group (0 = group off) and the helper's own PID (never reported)
    let mut cm = CfgMap { limit: [0; 4], self_tgid: std::process::id(), udp_interval_s: cfg.udp_interval_s };
    for (i, g) in GROUPS.iter().enumerate() {
        if cfg.group_on(g) {
            cm.limit[i] = cfg.limits[i].max(1);
        }
    }
    let set_cfg = |bpf: &mut aya::Ebpf, cm: CfgMap| -> Result<(), String> {
        let m = bpf.map_mut("cfg").ok_or("map cfg missing")?;
        let mut a: Array<_, CfgMap> = Array::try_from(m).map_err(|e| e.to_string())?;
        a.set(0, &cm, 0).map_err(|e| e.to_string())
    };
    if let Err(e) = set_cfg(&mut bpf, cm) {
        return fatal(&mut out, "load_rejected", e);
    }
    let (mut attached, mut failed) = (Vec::new(), Vec::new());
    for (name, hook, group) in PROGRAMS {
        if !cfg.group_on(group) {
            continue;
        }
        match attach(&mut bpf, &btf, name, *hook) {
            Ok(()) => attached.push((*name).to_string()),
            Err(e) => failed.push(((*name).to_string(), e.chars().take(300).collect::<String>())),
        }
    }
    drop(btf); // ~6 MB of parsed kernel BTF are not needed any more
    let missing: Vec<&str> = REQUIRED.iter().copied().filter(|r| PROGRAMS.iter().any(|(n, _, g)| n == r && cfg.group_on(g)) && !attached.iter().any(|a| a == r)).collect();
    if attached.is_empty() || !missing.is_empty() {
        let d = failed.iter().map(|(n, e)| format!("{n}: {e}")).collect::<Vec<_>>().join("; ");
        // the kernel refused the program itself (verifier) or only the hook (missing symbol, no permission)
        let rejected = failed.iter().any(|(n, e)| (missing.contains(&n.as_str()) || attached.is_empty()) && e.starts_with("load:"));
        return fatal(&mut out, if rejected { "load_rejected" } else { "attach_failed" }, d);
    }
    let mut rb = match bpf.take_map("rb").map(RingBuf::try_from) {
        Some(Ok(r)) => r,
        _ => return fatal(&mut out, "load_rejected", "ring buffer map unusable"),
    };
    let counters: Option<PerCpuArray<_, u64>> = bpf.take_map("counters").and_then(|m| PerCpuArray::try_from(m).ok());

    // self test: start a marked program and wait for its exec event; the event also tells the helper's PID as the
    // kernel sees it (differs from ours in a PID namespace)
    let mut selftest = "skipped".to_string();
    let mut self_tgid = std::process::id();
    if cfg.selftest && cfg.group_on("exec") && attached.iter().any(|n| n == "ty_exec") {
        let marker = format!("tyrosd-selftest-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
        let child = std::process::Command::new("/proc/self/exe")
            .arg0(&marker)
            .arg("ebpf-selftest-child")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        selftest = "failed".into();
        if let Ok(mut ch) = child {
            let t0 = Instant::now();
            'w: while t0.elapsed() < Duration::from_secs(3) {
                while let Some(item) = rb.next() {
                    let b: &[u8] = &item;
                    if let Some(ev) = crate::events::parse(b) {
                        if let crate::events::Kind::Exec { argv, .. } = &ev.kind {
                            if argv.first().is_some_and(|a| *a == marker) {
                                self_tgid = ev.h.ppid;
                                selftest = "ok".into();
                                break 'w;
                            }
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let _ = ch.wait();
        }
        if selftest == "ok" && self_tgid != cm.self_tgid {
            cm.self_tgid = self_tgid;
            let _ = set_cfg(&mut bpf, cm);
        }
        if selftest != "ok" {
            return fatal(&mut out, "selftest_failed", "the exec of a marked test program was not seen");
        }
    }
    let ready = Ready { attached, failed, selftest, kernel: kernel_release(), ring_kb: cfg.ring_kb, obj_bytes: OBJ.len(), self_tgid };
    if !send(&mut out, T_READY, &ready) {
        return 0;
    }

    let start = Instant::now();
    let mut last_stats = Instant::now();
    let (mut forwarded, mut bytes) = (0u64, 0u64);
    let mut batch: Vec<u8> = Vec::with_capacity(48 * 1024);
    let exits = |c: &Option<PerCpuArray<_, u64>>| -> u64 { c.as_ref().and_then(|c| c.get(&(GROUPS.len() as u32 * 4), 0).ok()).map(|v| v.iter().sum()).unwrap_or(0) };
    let sum = |c: &Option<PerCpuArray<_, u64>>| -> [[u64; 4]; 4] {
        let mut k = [[0u64; 4]; 4];
        if let Some(c) = c {
            for (g, row) in k.iter_mut().enumerate() {
                for (s, cell) in row.iter_mut().enumerate() {
                    *cell = c.get(&((g * 4 + s) as u32), 0).map(|v| v.iter().sum()).unwrap_or(0);
                }
            }
        }
        k
    };
    loop {
        if TERM.load(Ordering::Relaxed) || (cfg.parent_pid != 0 && unsafe { libc::getppid() } as u32 != cfg.parent_pid) {
            break;
        }
        let mut n = 0;
        while let Some(item) = rb.next() {
            let b: &[u8] = &item;
            if b.len() <= crate::events::MAX_EVENT {
                batch.extend_from_slice(b);
                n += 1;
                forwarded += 1;
                bytes += b.len() as u64;
            }
            if batch.len() >= 64 * 1024 {
                if write_frame(&mut out, T_EVENTS, &batch).is_err() {
                    return 0;
                }
                batch.clear();
            }
        }
        if !batch.is_empty() {
            if write_frame(&mut out, T_EVENTS, &batch).is_err() {
                return 0; // the agent is gone: end, the kernel removes the programs
            }
            batch.clear();
        }
        let busy = n > 0;
        if last_stats.elapsed() >= Duration::from_secs(cfg.stats_s) {
            last_stats = Instant::now();
            let st = WStats { kernel: sum(&counters), exits: exits(&counters), forwarded, bytes, rss_kb: rss_kb(), cpu_ms: cpu_ms(), uptime_s: start.elapsed().as_secs() };
            if !send(&mut out, T_STATS, &st) {
                return 0;
            }
        }
        std::thread::sleep(Duration::from_millis(if busy { cfg.busy_ms } else { cfg.idle_ms }));
    }
    // orderly end: programs are detached when `bpf` is dropped
    let st = WStats { kernel: sum(&counters), exits: exits(&counters), forwarded, bytes, rss_kb: rss_kb(), cpu_ms: cpu_ms(), uptime_s: start.elapsed().as_secs() };
    let _ = send(&mut out, T_STATS, &st);
    let _ = out.flush();
    drop(bpf);
    0
}
