//! Kernel side (feature `bpf`): loads the compiled BPF object with aya (CO-RE, no kernel headers needed at run time)
//! and attaches the uprobes to the web server's libssl files. Dropping the `Loader` (or the death of the process)
//! unloads every program.

use crate::helper::{Attached, Kernel, Source};
use crate::support::{Scan, Target};
use anyhow_free::Res;
use aya::{
    maps::{Array, HashMap as BpfHash, MapData, PerCpuArray, RingBuf},
    programs::{uprobe::UProbeScope, BtfTracePoint, UProbe},
    Btf, Ebpf, EbpfLoader,
};
use std::collections::HashSet;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

mod anyhow_free {
    pub type Res<T> = Result<T, String>;
}

/// compiled by `bpf/build.sh` (clang, CO-RE); the object is part of the agent binary
static OBJ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/tls.bpf.o"));

/// SHA-256 of the embedded object (shown by `tls scan`/hello and in the release notes)
pub const OBJ_SHA256: &str = env!("TYROSD_TLS_BPF_SHA256");

pub struct Loader {
    bpf: Ebpf,
    rb: RingBuf<MapData>,
    cnt: PerCpuArray<MapData, u64>,
    pids: BpfHash<MapData, u32, u8>,
    uids: BpfHash<MapData, u32, u8>,
    cgrps: BpfHash<MapData, u64, u8>,
    cfg: Array<MapData, u32>,
    attached: HashSet<(u64, u64)>,
    sys_enter: bool,
    /// an Apache library was attached the conn_rec way (the sys_enter tracepoint is then only a fallback)
    apr_mode: bool,
    /// the fallback was tried once (a failure is not retried every second)
    heal_tried: bool,
    /// the exit hook that removes a finished process from the lists (root pid namespace mode only; fail open)
    exit_hook: bool,
    strict: bool,
    btf: Btf,
}

/// inode number of the root pid namespace (PROC_PID_INIT_INO)
const INIT_PID_NS_INO: u64 = 0xEFFF_FFFC;

/// the agent runs in the root pid namespace: its pid numbers are the kernel's (see tls.bpf.c)
pub fn pid_strict(nsino: u64) -> bool {
    nsino == INIT_PID_NS_INO
}

/// "pid" (identity by process list) or "uid" (nested namespace: process list for the own namespace, user ids otherwise)
pub fn ident_mode() -> &'static str {
    let ino = std::fs::metadata("/proc/self/ns/pid").map(|m| m.ino()).unwrap_or(0);
    if pid_strict(ino) {
        "pid"
    } else {
        "uid"
    }
}

/// names the kernel filter knows (a longer list is refused by `Loader::new`, never cut silently)
pub const MAX_COMMS: usize = 8;

/// calls per second on the whole host that the kernel side passes on (the helper judges about 6 000 requests per second
/// within its CPU limit, a request is about two calls); what comes in faster is shed there and counted
pub const RATE_TOTAL: u32 = 12_000;

fn comm_bytes(comms: &[String]) -> [u8; 128] {
    let mut w = [0u8; 128];
    for (i, c) in comms.iter().take(MAX_COMMS).enumerate() {
        for (j, b) in c.bytes().take(15).enumerate() {
            w[i * 16 + j] = b;
        }
    }
    w
}

impl Loader {
    pub fn new(comms: &[String], min_len: u32, rate_total: u32) -> Res<Self> {
        if OBJ.is_empty() {
            return Err("no_object: this build carries no BPF object".into());
        }
        let btf = Btf::from_sys_fs().map_err(|e| format!("btf: {e}"))?;
        if comms.len() > MAX_COMMS {
            return Err(format!("too many program names ({} > {MAX_COMMS})", comms.len()));
        }
        let wc = comm_bytes(comms);
        // the namespace in which the pids of the scan are valid (see tls.bpf.c)
        let (nsdev, nsino) = std::fs::metadata("/proc/self/ns/pid").map(|m| (m.dev(), m.ino())).unwrap_or((0, 0));
        // lab switch: a wrong offset proves the self-check and the fall back to the sys_enter way
        let conn_off: u32 = crate::lab_env("TYROSD_TLS_CONN_OFF").and_then(|v| v.parse().ok()).unwrap_or(32);
        let mut bpf = EbpfLoader::new()
            .btf(&btf)
            .override_global("pidns_dev", &nsdev, true)
            .override_global("pidns_ino", &nsino, true)
            .override_global("pid_strict", &(pid_strict(nsino) as u32), true)
            .override_global("min_len", &min_len, true)
            .override_global("want_comm", &wc, true)
            .override_global("conn_client_addr_off", &conn_off, true)
            .override_global("rate_total", &(if rate_total == 0 { RATE_TOTAL } else { rate_total }), true)
            .load(OBJ)
            .map_err(|e| format!("load: {e}"))?;
        let rb = RingBuf::try_from(bpf.take_map("tyrosec_rb").ok_or("no ring buffer")?).map_err(|e| format!("rb: {e}"))?;
        let cnt = PerCpuArray::try_from(bpf.take_map("tyrosec_cnt").ok_or("no counters")?).map_err(|e| format!("cnt: {e}"))?;
        let pids = BpfHash::try_from(bpf.take_map("tyrosec_pids").ok_or("no pid map")?).map_err(|e| format!("pids: {e}"))?;
        let uids = BpfHash::try_from(bpf.take_map("tyrosec_uids").ok_or("no uid map")?).map_err(|e| format!("uids: {e}"))?;
        let cgrps = BpfHash::try_from(bpf.take_map("tyrosec_cgrps").ok_or("no cgroup map")?).map_err(|e| format!("cgrps: {e}"))?;
        let cfg = Array::try_from(bpf.take_map("tyrosec_cfg").ok_or("no cfg map")?).map_err(|e| format!("cfg: {e}"))?;
        Ok(Loader { bpf, rb, cnt, pids, uids, cgrps, cfg, attached: HashSet::new(), sys_enter: false, apr_mode: false, heal_tried: false, exit_hook: false, strict: pid_strict(nsino), btf })
    }

    /// Hand the identity of the web servers to the kernel filter: the pids and user ids of the trusted processes of the last
    /// scan replace the previous lists (a process that left is dropped; a worker forked since joins by itself).
    fn sync_identity(&mut self, scan: &Scan) {
        let want: HashSet<u32> = scan.pids.iter().copied().collect();
        let have: Vec<u32> = self.pids.keys().flatten().collect();
        for k in have {
            if !want.contains(&k) {
                let _ = self.pids.remove(&k);
            }
        }
        for p in &want {
            let _ = self.pids.insert(p, &1u8, 0);
        }
        let want: HashSet<u32> = scan.uids.iter().copied().collect();
        let have: Vec<u32> = self.uids.keys().flatten().collect();
        for k in have {
            if !want.contains(&k) {
                let _ = self.uids.remove(&k);
            }
        }
        for u in &want {
            let _ = self.uids.insert(u, &1u8, 0);
        }
        let want: HashSet<u64> = scan.cgroups.iter().copied().collect();
        let have: Vec<u64> = self.cgrps.keys().flatten().collect();
        for k in have {
            if !want.contains(&k) {
                let _ = self.cgrps.remove(&k);
            }
        }
        for c in &want {
            let _ = self.cgrps.insert(c, &1u8, 0);
        }
    }

    fn attach_target(&mut self, t: &Target, out: &mut Attached) {
        // lab switch: measure/compare the host-wide sys_enter way for Apache
        let mode = if t.fd_mode == "apr_conn" && crate::lab_env("TYROSD_TLS_FORCE_SYSCALL").is_some() { "syscall" } else { t.fd_mode };
        let mut plan: Vec<(&str, &str)> = vec![("tyrosec_ssl_write", "SSL_write"), ("tyrosec_ssl_read", "SSL_read"), ("tyrosec_ssl_read_ret", "SSL_read")];
        if t.syms.write_ex {
            plan.push(("tyrosec_ssl_write_ex", "SSL_write_ex"));
        }
        if t.syms.read_ex {
            plan.push(("tyrosec_ssl_read_ex", "SSL_read_ex"));
            plan.push(("tyrosec_ssl_read_ex_ret", "SSL_read_ex"));
        }
        if mode == "set_fd" {
            plan.push(("tyrosec_ssl_set_fd", "SSL_set_fd"));
        } else if mode == "apr_conn" {
            plan.push(("tyrosec_ssl_set_ex_data", "SSL_set_ex_data"));
            plan.push(("tyrosec_ssl_write_ret", "SSL_write"));
            self.apr_mode = true;
        } else {
            plan.push(("tyrosec_ssl_write_ret", "SSL_write"));
        }
        if t.syms.free {
            plan.push(("tyrosec_ssl_free", "SSL_free"));
        }
        let mut ok = 0;
        for (p, sym) in plan {
            let r: Res<()> = (|| {
                let up: &mut UProbe = self.bpf.program_mut(p).ok_or("no program")?.try_into().map_err(|e| format!("{e}"))?;
                // loading twice is refused by aya; ignore that case (the program is shared by all libraries)
                let _ = up.load();
                // all processes: the probes sit on the library file, so a worker started later (reload) is covered at once;
                // who is observed is decided in the kernel program (comm + identity), see tls.bpf.c
                up.attach([sym], &t.lib_path, UProbeScope::AllProcesses).map_err(|e| format!("{e}"))?;
                Ok(())
            })();
            match r {
                Ok(()) => {
                    ok += 1;
                    out.programs += 1;
                }
                Err(e) => out.failed.push(format!("{p}@{sym}: {e}")),
            }
        }
        if ok > 0 {
            self.attached.insert((t.dev, t.ino));
            out.libs.push(t.lib_path.clone());
        }
        if mode == "syscall" && !self.sys_enter {
            // programs without SSL_set_fd and without the Apache way: the socket syscall inside an SSL call names the fd
            match self.attach_sys_enter() {
                Ok(()) => out.programs += 1,
                Err(e) => out.failed.push(format!("sys_enter: {e}")),
            }
        }
    }

    fn attach_sys_enter(&mut self) -> Res<()> {
        let tp: &mut BtfTracePoint = self.bpf.program_mut("tyrosec_sys_enter").ok_or("no program")?.try_into().map_err(|e| format!("{e}"))?;
        tp.load("sys_enter", &self.btf).map_err(|e| format!("{e}"))?;
        tp.attach().map_err(|e| format!("{e}"))?;
        self.sys_enter = true;
        Ok(())
    }
}

impl Source for Loader {
    fn wait(&mut self, ms: i32) {
        let mut pfd = libc::pollfd { fd: self.rb.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        unsafe { libc::poll(&mut pfd, 1, ms) };
    }

    fn drain(&mut self, f: &mut dyn FnMut(&[u8]), max: usize) -> usize {
        let mut n = 0;
        while n < max {
            let Some(item) = self.rb.next() else { break };
            f(&item);
            n += 1;
        }
        n
    }

    fn kernel(&mut self) -> Kernel {
        let mut v = [0u64; 16];
        for (k, x) in v.iter_mut().enumerate() {
            *x = self.cnt.get(&(k as u32), 0).map(|c| c.iter().sum()).unwrap_or(0);
        }
        let (apr_ok, apr_bad) = (v[14], v[15]);
        // self-healing: if the conn_rec layout does not fit (the sanity check refuses every connection of the identified
        // Apache workers; both counters only move after the kernel program accepted name AND identity), fall back once to the
        // host-wide sys_enter tracepoint (costs more, but names the connection without knowing Apache's structures)
        if self.apr_mode && !self.sys_enter && !self.heal_tried && apr_bad >= 3 && apr_ok == 0 {
            self.heal_tried = true;
            let _ = self.attach_sys_enter();
        }
        Kernel {
            tls_calls: v[0],
            tls_events: v[1],
            tls_dropped_events: v[2],
            tls_bytes: v[3],
            fd_hit: v[4],
            fd_miss: v[5],
            skipped_small: v[6],
            filtered_comm: v[7],
            rate_dropped: v[8],
            id_rejected: v[9],
            not_socket: v[10],
            pid_added: v[11],
            conn_dropped: v[12],
            head_reserve: v[13],
            apr_ok,
            apr_bad,
            syscall_fallback: self.sys_enter,
        }
    }

    fn drops(&mut self) -> u64 {
        self.cnt.get(&2, 0).map(|v| v.iter().sum()).unwrap_or(0)
    }

    fn set_throttle(&mut self, level: u32) {
        let _ = self.cfg.set(0, &level, 0);
    }

    fn attach_new(&mut self, scan: &Scan) -> Attached {
        let mut a = Attached::default();
        self.sync_identity(scan);
        if self.strict && !self.exit_hook {
            // a finished process leaves the lists at once (its number may be reused); without the hook the next scan and the
            // user id check still apply, so a failure here is not an error
            self.exit_hook = true;
            let r: Res<()> = (|| {
                let tp: &mut BtfTracePoint = self.bpf.program_mut("tyrosec_exit").ok_or("no program")?.try_into().map_err(|e| format!("{e}"))?;
                tp.load("sched_process_exit", &self.btf).map_err(|e| format!("{e}"))?;
                tp.attach().map_err(|e| format!("{e}"))?;
                Ok(())
            })();
            if let Err(e) = r {
                a.failed.push(format!("exit_hook (optional): {e}"));
            }
        }
        for t in &scan.targets {
            if !self.attached.contains(&(t.dev, t.ino)) {
                self.attach_target(t, &mut a);
            }
        }
        a
    }
}
