//! Kernel events (ring buffer layout of `agent/ebpf/src/events.h`) and their bounded parser.
//!
//! The bytes come from the kernel but their CONTENT (comm, file names, argv, module names) is chosen by whoever runs
//! a process on the host - an attacker included. The parser therefore only copies, never interprets: fixed maximum
//! lengths, lossy UTF-8, no panic on any input (fuzzed in the tests), unknown kinds are skipped by their size field.

pub const EV_EXEC: u32 = 1;
pub const EV_EXIT: u32 = 2;
pub const EV_NET: u32 = 3;
pub const EV_UDP: u32 = 4;
pub const EV_MODULE: u32 = 5;
pub const EV_BPF: u32 = 6;
pub const EV_MEMFD: u32 = 7;

const HDR: usize = 72;
const EXEC_FIXED: usize = 240;
const ARGV_MAX: usize = 1023;
pub const F_ARGV_TRUNC: u32 = 1;
/// Largest event the kernel side can produce (a frame must never exceed this)
pub const MAX_EVENT: usize = EXEC_FIXED + ARGV_MAX + 1;

/// Common part of every event
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Hdr {
    pub ts_ns: u64,
    pub tgid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub flags: u32,
    pub cgroup: u64,
    pub comm: String,
    /// comm of the parent process, taken in the kernel (also for parents that have already exited)
    pub pcomm: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    Exec { file: String, argv: Vec<String>, truncated: bool },
    Exit { code: i32 },
    /// TCP connect attempt (`accept == false`) or accept; `dst` is the peer address
    Net { accept: bool, udp: bool, family: u8, sport: u16, dport: u16, count: u32, src: [u8; 16], dst: [u8; 16] },
    Module { sub: u32, name: String, arg0: i64 },
    Bpf { cmd: u32 },
    Memfd { name: String },
}

#[derive(Clone, Debug, PartialEq)]
pub struct KEvent {
    pub h: Hdr,
    pub kind: Kind,
}

fn u32at(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map(|x| u32::from_ne_bytes([x[0], x[1], x[2], x[3]])).unwrap_or(0)
}
fn u64at(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8).map(|x| u64::from_ne_bytes([x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]])).unwrap_or(0)
}
fn u16at(b: &[u8], o: usize) -> u16 {
    b.get(o..o + 2).map(|x| u16::from_ne_bytes([x[0], x[1]])).unwrap_or(0)
}

/// NUL terminated text of a fixed field; control characters are replaced (log injection), at most `max` bytes.
/// Invisible formatting characters (right-to-left override and friends) are replaced as well: they make a file name read
/// differently from what it is.
fn cstr(b: &[u8], max: usize) -> String {
    let b = &b[..b.len().min(max)];
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..n])
        .chars()
        .map(|c| if c.is_control() || matches!(c, '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}') { '?' } else { c })
        .collect()
}

/// Parse one event (`b` = exactly the bytes of one event). `None` for unknown kinds and short or inconsistent data.
pub fn parse(b: &[u8]) -> Option<KEvent> {
    if b.len() < HDR {
        return None;
    }
    let kind = u32at(b, 0);
    let h = Hdr {
        ts_ns: u64at(b, 8),
        tgid: u32at(b, 16),
        ppid: u32at(b, 20),
        uid: u32at(b, 24),
        flags: u32at(b, 28),
        cgroup: u64at(b, 32),
        comm: cstr(&b[40..56], 16),
        pcomm: cstr(&b[56..72], 16),
    };
    let k = match kind {
        EV_EXEC => {
            if b.len() < EXEC_FIXED {
                return None;
            }
            let alen = (u32at(b, 232) as usize).min(ARGV_MAX).min(b.len() - EXEC_FIXED);
            // empty arguments stay (`sh -c "" x`): dropping them would move every later position. Only the NUL that ends the
            // last argument is not an argument of its own.
            let raw = &b[EXEC_FIXED..EXEC_FIXED + alen];
            let raw = raw.strip_suffix(&[0]).unwrap_or(raw);
            let argv: Vec<String> = if raw.is_empty() { Vec::new() } else { raw.split(|&c| c == 0).take(64).map(|s| cstr(s, 512)).collect() };
            Kind::Exec { file: cstr(&b[72..232], 160), argv, truncated: h.flags & F_ARGV_TRUNC != 0 }
        }
        EV_EXIT => {
            if b.len() < 80 {
                return None;
            }
            Kind::Exit { code: u32at(b, 72) as i32 }
        }
        EV_NET | EV_UDP => {
            if b.len() < 120 {
                return None;
            }
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&b[88..104]);
            dst.copy_from_slice(&b[104..120]);
            Kind::Net {
                accept: b[72] == 1,
                udp: kind == EV_UDP,
                family: b[74],
                sport: u16at(b, 76),
                dport: u16::from_be(u16at(b, 78)),
                count: u32at(b, 80),
                src,
                dst,
            }
        }
        EV_MODULE | EV_BPF | EV_MEMFD => {
            if b.len() < 160 {
                return None;
            }
            let cmd = u32at(b, 88);
            match kind {
                EV_MODULE => Kind::Module { sub: cmd, name: cstr(&b[96..160], 64), arg0: u64at(b, 72) as i64 },
                EV_BPF => Kind::Bpf { cmd },
                _ => Kind::Memfd { name: cstr(&b[96..160], 64) },
            }
        }
        _ => return None,
    };
    Some(KEvent { h, kind: k })
}

/// Split a batch of events as the kernel wrote them (each starts with kind + size) and parse each one. Stops at the
/// first inconsistent size field; returns the parsed events and the number of unusable bytes (unknown kinds count
/// as skipped, not as an error).
pub fn parse_batch(mut b: &[u8]) -> (Vec<KEvent>, usize) {
    let mut out = Vec::new();
    while b.len() >= 8 {
        let size = u32at(b, 4) as usize;
        if size < 8 || size > MAX_EVENT || size > b.len() {
            return (out, b.len());
        }
        if let Some(e) = parse(&b[..size]) {
            out.push(e);
        }
        b = &b[size..];
    }
    (out, b.len())
}

/// Text form of an address (`family` 2 = IPv4, 10 = IPv6)
pub fn ip_text(family: u8, a: &[u8; 16]) -> String {
    if family == 2 {
        format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])
    } else {
        std::net::Ipv6Addr::from(*a).to_string()
    }
}

/// Encode events like the kernel does (tests of this crate and of the supervisor)
#[cfg(test)]
pub mod testenc {
    use super::*;

    pub fn hdr(kind: u32, size: usize, tgid: u32, ppid: u32, comm: &str) -> Vec<u8> {
        hdr_p(kind, size, tgid, ppid, comm, "")
    }

    pub fn hdr_p(kind: u32, size: usize, tgid: u32, ppid: u32, comm: &str, pcomm: &str) -> Vec<u8> {
        let mut v = vec![0u8; size];
        v[0..4].copy_from_slice(&kind.to_ne_bytes());
        v[4..8].copy_from_slice(&(size as u32).to_ne_bytes());
        v[8..16].copy_from_slice(&1_000_000_000u64.to_ne_bytes());
        v[16..20].copy_from_slice(&tgid.to_ne_bytes());
        v[20..24].copy_from_slice(&ppid.to_ne_bytes());
        let c = comm.as_bytes();
        v[40..40 + c.len().min(15)].copy_from_slice(&c[..c.len().min(15)]);
        let pc = pcomm.as_bytes();
        v[56..56 + pc.len().min(15)].copy_from_slice(&pc[..pc.len().min(15)]);
        v
    }

    pub fn exec(tgid: u32, ppid: u32, comm: &str, file: &str, argv: &[&str]) -> Vec<u8> {
        exec_p(tgid, ppid, comm, "", file, argv)
    }

    pub fn exec_p(tgid: u32, ppid: u32, comm: &str, pcomm: &str, file: &str, argv: &[&str]) -> Vec<u8> {
        let mut a = Vec::new();
        for x in argv {
            a.extend_from_slice(x.as_bytes());
            a.push(0);
        }
        a.truncate(ARGV_MAX);
        let mut v = hdr_p(EV_EXEC, EXEC_FIXED + a.len(), tgid, ppid, comm, pcomm);
        v[72..72 + file.len().min(159)].copy_from_slice(&file.as_bytes()[..file.len().min(159)]);
        v[232..236].copy_from_slice(&(a.len() as u32).to_ne_bytes());
        v[EXEC_FIXED..].copy_from_slice(&a);
        v
    }

    pub fn net(kind: u32, tgid: u32, comm: &str, accept: bool, dst: [u8; 4], dport: u16) -> Vec<u8> {
        let mut v = hdr(kind, 120, tgid, 1, comm);
        v[72] = accept as u8;
        v[73] = if kind == EV_UDP { 17 } else { 6 };
        v[74] = 2;
        v[78..80].copy_from_slice(&dport.to_be_bytes());
        v[80..84].copy_from_slice(&1u32.to_ne_bytes());
        v[104..108].copy_from_slice(&dst);
        v
    }

    pub fn sys(kind: u32, tgid: u32, comm: &str, cmd: u32, name: &str) -> Vec<u8> {
        sys_p(kind, tgid, comm, "", cmd, name)
    }

    pub fn sys_p(kind: u32, tgid: u32, comm: &str, pcomm: &str, cmd: u32, name: &str) -> Vec<u8> {
        let mut v = hdr_p(kind, 160, tgid, 1, comm, pcomm);
        v[88..92].copy_from_slice(&cmd.to_ne_bytes());
        let n = name.as_bytes();
        v[96..96 + n.len().min(63)].copy_from_slice(&n[..n.len().min(63)]);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::testenc::*;
    use super::*;

    #[test]
    fn exec_with_argv_is_parsed() {
        let b = exec(4242, 1, "curl", "/usr/bin/curl", &["curl", "-s", "http://x/y"]);
        let e = parse(&b).unwrap();
        assert_eq!((e.h.tgid, e.h.ppid, e.h.comm.as_str()), (4242, 1, "curl"));
        match e.kind {
            Kind::Exec { file, argv, truncated } => {
                assert_eq!(file, "/usr/bin/curl");
                assert_eq!(argv, ["curl", "-s", "http://x/y"]);
                assert!(!truncated);
            }
            k => panic!("{k:?}"),
        }
    }

    /// L6: empty arguments keep their position, invisible direction characters are replaced
    #[test]
    fn empty_arguments_keep_their_position() {
        let e = parse(&exec(1, 1, "sh", "/bin/sh", &["sh", "-c", "", "x"])).unwrap();
        assert!(matches!(&e.kind, Kind::Exec { argv, .. } if argv == &["sh", "-c", "", "x"]), "{:?}", e.kind);
        let e = parse(&exec(1, 1, "sh", "/bin/sh", &["sh", ""])).unwrap();
        assert!(matches!(&e.kind, Kind::Exec { argv, .. } if argv == &["sh", ""]), "{:?}", e.kind);
        let e = parse(&exec(1, 1, "evil\u{202E}fdp.exe", "/tmp/a\u{202E}b", &["a\u{200B}b"])).unwrap();
        match e.kind {
            Kind::Exec { file, argv, .. } => assert!(!file.contains('\u{202E}') && !argv[0].contains('\u{200B}') && !e.h.comm.contains('\u{202E}')),
            k => panic!("{k:?}"),
        }
    }

    #[test]
    fn net_and_sys_events() {
        let e = parse(&net(EV_NET, 7, "nginx", false, [10, 1, 2, 3], 443)).unwrap();
        match e.kind {
            Kind::Net { accept, udp, dport, dst, family, .. } => {
                assert!(!accept && !udp);
                assert_eq!(dport, 443);
                assert_eq!(ip_text(family, &dst), "10.1.2.3");
            }
            k => panic!("{k:?}"),
        }
        assert!(matches!(parse(&net(EV_UDP, 7, "x", false, [1, 1, 1, 1], 9999)).unwrap().kind, Kind::Net { udp: true, .. }));
        assert!(matches!(parse(&sys(EV_MEMFD, 9, "x", 0, "a\nb")).unwrap().kind, Kind::Memfd { name } if name == "a?b"));
        assert!(matches!(parse(&sys(EV_BPF, 9, "x", 5, "")).unwrap().kind, Kind::Bpf { cmd: 5 }));
    }

    #[test]
    fn control_characters_in_names_are_replaced() {
        let b = exec(1, 1, "a\x1b[31mb", "/x\ny", &["a\rb"]);
        let e = parse(&b).unwrap();
        assert_eq!(e.h.comm, "a?[31mb");
        match e.kind {
            Kind::Exec { file, argv, .. } => assert_eq!((file.as_str(), argv[0].as_str()), ("/x?y", "a?b")),
            _ => panic!(),
        }
    }

    #[test]
    fn batch_split_and_unknown_kinds() {
        let mut all = exec(1, 1, "sh", "/bin/sh", &["sh"]);
        let mut unknown = hdr(99, 80, 1, 1, "x");
        unknown[4..8].copy_from_slice(&80u32.to_ne_bytes());
        all.extend_from_slice(&unknown);
        all.extend_from_slice(&sys(EV_MEMFD, 2, "y", 0, "m"));
        let (v, rest) = parse_batch(&all);
        assert_eq!((v.len(), rest), (2, 0));
        // damaged size field: stops, does not panic
        let mut bad = all.clone();
        bad[4..8].copy_from_slice(&1_000_000u32.to_ne_bytes());
        let (v, rest) = parse_batch(&bad);
        assert!(v.is_empty() && rest == bad.len());
    }

    #[test]
    fn argv_length_larger_than_the_data_is_cut() {
        let mut b = exec(1, 1, "sh", "/bin/sh", &["sh", "-c", "x"]);
        b[232..236].copy_from_slice(&u32::MAX.to_ne_bytes());
        let e = parse(&b).unwrap();
        assert!(matches!(e.kind, Kind::Exec { argv, .. } if argv.len() == 3));
    }

    #[test]
    fn random_and_damaged_input_never_panics() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let base = [exec(1, 1, "sh", "/bin/sh", &["sh", "-c", "id"]), net(EV_NET, 1, "x", true, [1, 2, 3, 4], 80), sys(EV_MODULE, 1, "x", 1, "m")];
        for i in 0..30_000 {
            let mut b = base[i % 3].clone();
            for _ in 0..(next() % 8) {
                let p = (next() as usize) % b.len();
                b[p] = next() as u8;
            }
            b.truncate((next() as usize) % (b.len() + 1));
            let _ = parse(&b);
            let _ = parse_batch(&b);
        }
        let junk: Vec<u8> = (0..4096).map(|_| next() as u8).collect();
        for w in [1usize, 7, 56, 100, 4096] {
            let _ = parse_batch(&junk[..w.min(junk.len())]);
        }
    }
}
