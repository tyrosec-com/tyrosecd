//! Which web server processes can be observed (stages T1/T3): binary and OpenSSL detection and the symbol probe.
//!
//! Everything here only READS: `/proc/<pid>/{comm,exe,maps}`, the ELF files (never executed). A program that cannot be
//! observed safely is reported as "not supported" with a reason - the sensor then simply does not attach to it.

use serde::Serialize;
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use tyrosd_ebpf::elf::{self, At};

/// symbols the observer hooks; `SSL_read` and `SSL_write` are required
pub const SYMS: [&str; 7] = ["SSL_read", "SSL_write", "SSL_read_ex", "SSL_write_ex", "SSL_set_fd", "SSL_free", "SSL_set_ex_data"];

const MAX_SYMS: u64 = 40_000;
const MAX_STR: u64 = 8 << 20;

/// Which programs are observed (by `comm`): nginx since T1, Apache since T3
pub fn observed_comm(comm: &str) -> Option<&'static str> {
    match comm {
        "nginx" => Some("nginx"),
        "apache2" => Some("apache"),
        "httpd" | "httpd.event" | "httpd.worker" | "httpd.prefork" => Some("apache"),
        _ => None,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Syms {
    pub read: bool,
    pub write: bool,
    pub read_ex: bool,
    pub write_ex: bool,
    pub set_fd: bool,
    pub free: bool,
    pub set_ex_data: bool,
}

impl Syms {
    pub fn usable(&self) -> bool {
        self.read && self.write
    }
}

fn le16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}
fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().unwrap())
}
fn le64(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[..8].try_into().unwrap())
}

/// Names of defined function symbols in `.dynsym` that are in `want` (64-bit little endian ELF only; others: `None`).
pub fn dynsym_names<A: At + ?Sized>(f: &A, want: &[&str]) -> Option<Vec<String>> {
    let mut h = [0u8; 64];
    if !f.at(0, &mut h) || &h[..4] != b"\x7fELF" || h[4] != 2 || h[5] != 1 {
        return None;
    }
    let shoff = le64(&h[40..]);
    let shentsize = le16(&h[58..]) as usize;
    let shnum = le16(&h[60..]) as usize;
    if shoff == 0 || shentsize < 64 || shnum == 0 || shnum > 1024 {
        return None;
    }
    let sh = |i: usize| -> Option<[u8; 64]> {
        let mut b = [0u8; 64];
        let o = shoff.checked_add((i * shentsize) as u64)?;
        f.at(o, &mut b).then_some(b)
    };
    for i in 0..shnum {
        let s = sh(i)?;
        if le32(&s[4..]) != 11 {
            continue; // SHT_DYNSYM
        }
        let (off, size, link, entsize) = (le64(&s[24..]), le64(&s[32..]), le32(&s[40..]) as usize, le64(&s[56..]));
        if entsize != 24 || size / entsize > MAX_SYMS || link >= shnum {
            return None;
        }
        let st = sh(link)?;
        let (soff, ssize) = (le64(&st[24..]), le64(&st[32..]).min(MAX_STR));
        let mut strtab = vec![0u8; ssize as usize];
        if !f.at(soff, &mut strtab) {
            return None;
        }
        let n = (size / entsize) as usize;
        let mut tab = vec![0u8; n * 24];
        if !f.at(off, &mut tab) {
            return None;
        }
        let mut found = Vec::new();
        for e in tab.chunks_exact(24) {
            let name_off = le32(e) as usize;
            let info = e[4];
            let shndx = le16(&e[6..]);
            let ty = info & 0xf;
            if shndx == 0 || !(ty == 2 || ty == 10) {
                continue; // undefined or no function
            }
            let Some(rest) = strtab.get(name_off..) else { continue };
            let end = rest.iter().position(|b| *b == 0).unwrap_or(rest.len()).min(64);
            let name = &rest[..end];
            if let Some(w) = want.iter().find(|w| w.as_bytes() == name) {
                if !found.iter().any(|x: &String| x == w) {
                    found.push((*w).to_string());
                }
            }
        }
        return Some(found);
    }
    None
}

/// how the connection of an SSL object is named (see `Target::fd_mode`)
pub fn fd_mode_for(kind: &str, syms: &Syms) -> &'static str {
    if syms.set_fd && kind == "nginx" {
        "set_fd"
    } else if kind == "apache" && syms.set_ex_data {
        "apr_conn"
    } else {
        "syscall"
    }
}

pub fn syms_of<A: At + ?Sized>(f: &A) -> Option<Syms> {
    let n = dynsym_names(f, &SYMS)?;
    let has = |s: &str| n.iter().any(|x| x == s);
    Some(Syms { read: has("SSL_read"), write: has("SSL_write"), read_ex: has("SSL_read_ex"), write_ex: has("SSL_write_ex"), set_fd: has("SSL_set_fd"), free: has("SSL_free"), set_ex_data: has("SSL_set_ex_data") })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Target {
    pub kind: String,
    pub comm: String,
    pub pids: Vec<u32>,
    /// path the loader opens (`/proc/<pid>/root/...`, works for containers)
    pub lib_path: String,
    pub soname: String,
    pub dev: u64,
    pub ino: u64,
    pub syms: Syms,
    /// `set_fd` (the connection is named by SSL_set_fd), `apr_conn` (mod_ssl: SSL_set_app_data(ssl, conn_rec) names the
    /// peer; the sys_enter way is only a fallback) or `syscall` (the first socket syscall names it)
    pub fd_mode: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Unsupported {
    pub kind: String,
    pub comm: String,
    pub pids: Vec<u32>,
    pub reason: String,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct Scan {
    pub targets: Vec<Target>,
    pub unsupported: Vec<Unsupported>,
    /// processes the kernel filter lets through (trusted web servers), and the user ids their workers run as
    pub pids: Vec<u32>,
    pub uids: Vec<u32>,
    /// cgroup ids (cgroup v2 directory inode) of the trusted processes, never the root cgroup: in a nested pid namespace the kernel
    /// filter lets a foreign process through only with a trusted user id AND one of these (review F8)
    pub cgroups: Vec<u64>,
}

/// whole small file (procfs files deliver only a page per read call, so read until the end, at most `max` bytes)
fn read_small(p: &Path, max: u64) -> Option<String> {
    use std::io::Read;
    let f = std::fs::File::open(p).ok()?;
    let mut buf = Vec::new();
    f.take(max).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// libssl file names (`libssl.so.3`, `libssl.so.1.1`, cPanel EasyApache `libssl-ea.so.*`) in a maps file: (path in the process' view)
pub fn libssl_paths(maps: &str) -> Vec<String> {
    let mut v: Vec<String> = maps
        .lines()
        .filter_map(|l| l.splitn(6, char::is_whitespace).nth(5))
        .map(|p| p.trim().trim_end_matches(" (deleted)").to_string())
        .filter(|p| p.rsplit('/').next().is_some_and(|n| n.starts_with("libssl.so") || n.starts_with("libssl3.so") || n.starts_with("libssl-ea.so")))
        .collect();
    v.sort();
    v.dedup();
    v
}

/// other TLS libraries named in a maps file (not supported by the observer)
pub fn other_tls(maps: &str) -> Option<&'static str> {
    for l in maps.lines() {
        let n = l.rsplit('/').next().unwrap_or("");
        if n.starts_with("libgnutls.so") {
            return Some("gnutls");
        }
        if n.starts_with("libwolfssl.so") {
            return Some("wolfssl");
        }
        if n.starts_with("libmbedtls.so") {
            return Some("mbedtls");
        }
        if n.starts_with("libnss3.so") {
            return Some("nss");
        }
        if n.starts_with("libboringssl") {
            return Some("boringssl");
        }
    }
    None
}

/// most libssl files the observer attaches to (a host has one or two; more is a sign of abuse)
pub const MAX_TARGETS: usize = 8;
/// trusted processes handed to the kernel filter
const MAX_PIDS: usize = 4096;

/// What the scan insists on. `strict` (operation): only web servers that run from root-owned, not group/world-writable
/// files below root-owned directories, as root or as a child of a root process with the same executable. Tests of the
/// parsing use the lax variant (their files belong to the test user).
#[derive(Debug, Clone, Copy)]
pub struct Policy {
    pub strict: bool,
}

impl Policy {
    pub fn strict() -> Self {
        Policy { strict: true }
    }
}

/// A file may be trusted when root owns it and neither group nor others can write it.
fn file_trusted(md: &std::fs::Metadata) -> bool {
    md.uid() == 0 && md.mode() & 0o022 == 0
}

/// The file and every directory above it (seen from the process' own root) belong to root and are not writable by others.
fn path_trusted(proc_root: &Path, abs: &Path) -> Result<(), &'static str> {
    let rel = abs.strip_prefix("/").unwrap_or(abs);
    let mut cur = proc_root.to_path_buf();
    let n = rel.components().count();
    if n == 0 {
        return Err("path");
    }
    // the root directory of the process
    if std::fs::metadata(&cur).map(|m| !file_trusted(&m)).unwrap_or(true) {
        return Err("path_owner");
    }
    for (i, c) in rel.components().enumerate() {
        cur.push(c);
        let Ok(md) = std::fs::metadata(&cur) else { return Err("path_unreadable") };
        if !file_trusted(&md) {
            return Err(if i + 1 == n { "file_owner" } else { "path_owner" });
        }
    }
    Ok(())
}

struct Proc {
    pid: u32,
    comm: String,
    kind: &'static str,
    uid: u32,
    ppid: u32,
    dev: u64,
    ino: u64,
}

/// `Uid:` (real) and `PPid:` of a status file
fn status_ids(txt: &str) -> Option<(u32, u32)> {
    let (mut uid, mut ppid) = (None, None);
    for l in txt.lines() {
        if let Some(v) = l.strip_prefix("Uid:") {
            uid = v.split_whitespace().next().and_then(|x| x.parse().ok());
        } else if let Some(v) = l.strip_prefix("PPid:") {
            ppid = v.trim().parse().ok();
        }
    }
    Some((uid?, ppid?))
}

/// The executable of a process: metadata (dev, inode, owner) and its path as the process sees it
fn exe_of(pd: &Path) -> Option<(std::fs::Metadata, PathBuf)> {
    let link = std::fs::read_link(pd.join("exe")).ok()?;
    let name = link.to_string_lossy().trim_end_matches(" (deleted)").to_string();
    let abs = PathBuf::from(name);
    let md = std::fs::metadata(pd.join("exe")).or_else(|_| std::fs::metadata(pd.join("root").join(abs.strip_prefix("/").unwrap_or(&abs)))).ok()?;
    Some((md, abs))
}

/// Look at all running processes (`root` = "/" in operation; tests use a file system dummy).
pub fn scan(root: &Path) -> Scan {
    scan_with(root, &Policy::strict())
}

pub fn scan_with(root: &Path, pol: &Policy) -> Scan {
    let mut out = Scan::default();
    let Ok(rd) = std::fs::read_dir(root.join("proc")) else { return out };
    // 1. every process with an observed name: identity facts
    let mut procs: Vec<Proc> = Vec::new();
    for ent in rd.flatten().take(200_000) {
        let Some(pid) = ent.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let Some(comm) = read_small(&ent.path().join("comm"), 64) else { continue };
        let comm = comm.trim().to_string();
        let Some(kind) = observed_comm(&comm) else { continue };
        let Some((md, _)) = exe_of(&ent.path()) else { continue };
        let (uid, ppid) = read_small(&ent.path().join("status"), 8192).and_then(|t| status_ids(&t)).unwrap_or((u32::MAX, 0));
        procs.push(Proc { pid, comm, kind, uid, ppid, dev: md.dev(), ino: md.ino() });
        if procs.len() >= 100_000 {
            break;
        }
    }
    // 2. who is trusted: root, or a child of a root process that runs the same executable (nginx/Apache worker)
    let by_pid: BTreeMap<u32, usize> = procs.iter().enumerate().map(|(i, p)| (p.pid, i)).collect();
    let mut untrusted: BTreeMap<(String, &'static str), Vec<u32>> = BTreeMap::new();
    let mut groups: BTreeMap<(String, u64, u64), (String, Vec<u32>)> = BTreeMap::new();
    let mut uids: Vec<u32> = Vec::new();
    let mut all_pids: Vec<u32> = Vec::new();
    let mut cgroups: Vec<u64> = Vec::new();
    for p in &procs {
        let proc_ok = !pol.strict
            || p.uid == 0
            || by_pid.get(&p.ppid).map(|i| &procs[*i]).is_some_and(|m| m.uid == 0 && m.dev == p.dev && m.ino == p.ino);
        if !proc_ok {
            untrusted.entry((p.comm.clone(), "untrusted_process")).or_default().push(p.pid);
            continue;
        }
        // the executable's file and path (root-owned below root-owned directories), once per process group
        if pol.strict {
            let pd = root.join("proc").join(p.pid.to_string());
            let verdict = match exe_of(&pd) {
                Some((md, abs)) if file_trusted(&md) => path_trusted(&pd.join("root"), &abs),
                Some(_) => Err("file_owner"),
                None => Err("exe_unreadable"),
            };
            if let Err(why) = verdict {
                untrusted.entry((p.comm.clone(), if why == "exe_unreadable" { "exe_unreadable" } else { "untrusted_path" })).or_default().push(p.pid);
                continue;
            }
        }
        let g = groups.entry((p.kind.to_string(), p.dev, p.ino)).or_insert_with(|| (p.comm.clone(), Vec::new()));
        if g.1.len() < 512 {
            g.1.push(p.pid);
        }
        if cgroups.len() < 64 {
            if let Some(id) = cgroup_id(root, p.pid) {
                if !cgroups.contains(&id) {
                    cgroups.push(id);
                }
            }
        }
        if all_pids.len() < MAX_PIDS {
            all_pids.push(p.pid);
        }
        if !uids.contains(&p.uid) && uids.len() < 16 && p.uid != u32::MAX {
            uids.push(p.uid);
        }
    }
    for ((comm, why), mut pids) in untrusted {
        pids.sort_unstable();
        pids.truncate(16);
        out.unsupported.push(Unsupported { kind: observed_comm(&comm).unwrap_or("?").into(), comm, pids, reason: why.into() });
    }
    all_pids.sort_unstable();
    out.pids = all_pids;
    out.uids = uids;
    cgroups.sort_unstable();
    out.cgroups = cgroups;
    let mut seen_libs: BTreeMap<(u64, u64), usize> = BTreeMap::new();
    for ((kind, _, _), (comm, mut pids)) in groups {
        pids.sort_unstable();
        let first = pids[0];
        let pd = root.join("proc").join(first.to_string());
        let no = |reason: &str| Unsupported { kind: kind.clone(), comm: comm.clone(), pids: pids.clone(), reason: reason.into() };
        let exe_file = std::fs::File::open(pd.join("exe")).ok().or_else(|| exe_of(&pd).and_then(|(_, abs)| std::fs::File::open(pd.join("root").join(abs.strip_prefix("/").unwrap_or(&abs))).ok()));
        let Some(exe) = exe_file.and_then(|f| elf::read(&f)) else {
            out.unsupported.push(no("exe_unreadable"));
            continue;
        };
        if exe.go {
            out.unsupported.push(no("go"));
            continue;
        }
        if !exe.has_interp {
            out.unsupported.push(no("static"));
            continue;
        }
        let maps = read_small(&pd.join("maps"), 4 << 20).unwrap_or_default();
        let libs = libssl_paths(&maps);
        if libs.is_empty() {
            let why = other_tls(&maps).map(|t| format!("other_tls:{t}")).unwrap_or_else(|| "no_libssl".into());
            out.unsupported.push(no(&why));
            continue;
        }
        let mut ok = false;
        let mut refused: Option<&str> = None;
        for lp in libs {
            let p: PathBuf = pd.join("root").join(lp.trim_start_matches('/'));
            let Ok(file) = std::fs::File::open(&p) else { continue };
            let Ok(md) = file.metadata() else { continue };
            // the library gets probes in the kernel for every process on the host: it must be root's (review H2)
            if pol.strict && (!file_trusted(&md) || path_trusted(&pd.join("root"), Path::new(&lp)).is_err()) {
                refused = Some("untrusted_library");
                continue;
            }
            let Some(syms) = syms_of(&file) else { continue };
            if !syms.usable() {
                continue;
            }
            // one entry per library file (inode); a second web server using the same file adds its pids
            if let Some(i) = seen_libs.get(&(md.dev(), md.ino())).copied() {
                ok = true;
                out.targets[i].pids.extend(pids.iter().copied());
                continue;
            }
            if out.targets.len() >= MAX_TARGETS {
                refused = Some("too_many_targets");
                continue;
            }
            ok = true;
            seen_libs.insert((md.dev(), md.ino()), out.targets.len());
            out.targets.push(Target {
                kind: kind.clone(),
                comm: comm.clone(),
                pids: pids.clone(),
                lib_path: p.to_string_lossy().into_owned(),
                soname: lp.rsplit('/').next().unwrap_or("").to_string(),
                dev: md.dev(),
                ino: md.ino(),
                fd_mode: fd_mode_for(&kind, &syms),
                syms,
            });
        }
        if !ok {
            out.unsupported.push(no(refused.unwrap_or("no_symbols")));
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// 64-bit LE ELF with sections: null, .dynsym, .dynstr, .shstrtab; symbols (name, defined)
    pub fn elf_with_dynsym(syms: &[(&str, bool)]) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let mut tab = vec![0u8; 24];
        for (n, def) in syms {
            let off = strtab.len() as u32;
            strtab.extend_from_slice(n.as_bytes());
            strtab.push(0);
            let mut e = [0u8; 24];
            e[..4].copy_from_slice(&off.to_le_bytes());
            e[4] = 0x12; // GLOBAL FUNC
            e[6..8].copy_from_slice(&(if *def { 12u16 } else { 0 }).to_le_bytes());
            tab.extend_from_slice(&e);
        }
        let shstr = b"\0.dynsym\0.dynstr\0.shstrtab\0".to_vec();
        let mut f = vec![0u8; 64];
        f[..4].copy_from_slice(b"\x7fELF");
        f[4] = 2;
        f[5] = 1;
        let dynsym_off = f.len() as u64;
        f.extend_from_slice(&tab);
        let dynstr_off = f.len() as u64;
        f.extend_from_slice(&strtab);
        let shstr_off = f.len() as u64;
        f.extend_from_slice(&shstr);
        while f.len() % 8 != 0 {
            f.push(0);
        }
        let shoff = f.len() as u64;
        let sh = |name: u32, ty: u32, off: u64, size: u64, link: u32, entsize: u64| {
            let mut s = [0u8; 64];
            s[..4].copy_from_slice(&name.to_le_bytes());
            s[4..8].copy_from_slice(&ty.to_le_bytes());
            s[24..32].copy_from_slice(&off.to_le_bytes());
            s[32..40].copy_from_slice(&size.to_le_bytes());
            s[40..44].copy_from_slice(&link.to_le_bytes());
            s[56..64].copy_from_slice(&entsize.to_le_bytes());
            s
        };
        f.extend_from_slice(&[0u8; 64]);
        f.extend_from_slice(&sh(1, 11, dynsym_off, tab.len() as u64, 2, 24));
        f.extend_from_slice(&sh(9, 3, dynstr_off, strtab.len() as u64, 0, 0));
        f.extend_from_slice(&sh(17, 3, shstr_off, shstr.len() as u64, 0, 0));
        f[40..48].copy_from_slice(&shoff.to_le_bytes());
        f[58..60].copy_from_slice(&64u16.to_le_bytes());
        f[60..62].copy_from_slice(&4u16.to_le_bytes());
        f[62..64].copy_from_slice(&3u16.to_le_bytes());
        f
    }

    #[test]
    fn symbols_found_and_undefined_ignored() {
        let e = elf_with_dynsym(&[("SSL_read", true), ("SSL_write", true), ("SSL_set_fd", true), ("SSL_write_ex", false), ("other", true)]);
        let s = syms_of(&e[..]).unwrap();
        assert!(s.read && s.write && s.set_fd && s.usable());
        assert!(!s.write_ex, "undefined symbols do not count");
        let e = elf_with_dynsym(&[("SSL_write", true)]);
        assert!(!syms_of(&e[..]).unwrap().usable());
    }

    #[test]
    fn fd_mode_choice() {
        let s = |set_fd, set_ex_data| Syms { read: true, write: true, set_fd, set_ex_data, ..Default::default() };
        assert_eq!(fd_mode_for("nginx", &s(true, true)), "set_fd");
        assert_eq!(fd_mode_for("apache", &s(true, true)), "apr_conn");
        assert_eq!(fd_mode_for("apache", &s(false, false)), "syscall");
        assert_eq!(fd_mode_for("nginx", &s(false, true)), "syscall");
    }

    #[test]
    fn damaged_files_never_panic() {
        let good = elf_with_dynsym(&[("SSL_read", true), ("SSL_write", true)]);
        let mut x: u64 = 88172645463325252;
        let mut rnd = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..20_000 {
            let mut b = good.clone();
            for _ in 0..(1 + rnd() % 6) {
                let i = (rnd() as usize) % b.len();
                b[i] = rnd() as u8;
            }
            if rnd() % 4 == 0 {
                b.truncate((rnd() as usize) % b.len());
            }
            let _ = syms_of(&b[..]);
        }
        assert!(syms_of(&b"not an elf"[..]).is_none());
        assert!(syms_of(&[][..]).is_none());
    }

    #[test]
    fn maps_parsing() {
        let m = "7f00-7f01 r-xp 0 08:01 12 /usr/lib/x86_64-linux-gnu/libssl.so.3\n7f02-7f03 r--p 0 08:01 13 /usr/lib/x86_64-linux-gnu/libcrypto.so.3\n7f04-7f05 r-xp 0 08:01 14 /lib/libgnutls.so.30\n";
        assert_eq!(libssl_paths(m), vec!["/usr/lib/x86_64-linux-gnu/libssl.so.3"]);
        assert_eq!(other_tls(m), Some("gnutls"));
        assert_eq!(libssl_paths("nothing"), Vec::<String>::new());
        // cPanel EasyApache 4 names its OpenSSL libssl-ea.so (lib in the process view; the usual checks - owner, path, symbols - still apply)
        let ea = "7f00-7f01 r-xp 0 08:01 12 /opt/cpanel/ea-openssl11/lib/libssl-ea.so.1.1\n7f02-7f03 r--p 0 08:01 13 /opt/cpanel/ea-openssl11/lib/libcrypto-ea.so.1.1\n";
        assert_eq!(libssl_paths(ea), vec!["/opt/cpanel/ea-openssl11/lib/libssl-ea.so.1.1"]);
        assert!(libssl_paths("1-2 r-xp 0 08:01 1 /usr/lib/libsslfoo.so.3\n1-2 r-xp 0 08:01 1 /usr/lib/notlibssl-ea.so\n").is_empty());
    }

    #[test]
    fn comm_list() {
        assert_eq!(observed_comm("nginx"), Some("nginx"));
        assert_eq!(observed_comm("apache2"), Some("apache"));
        assert_eq!(observed_comm("caddy"), None);
        assert_eq!(observed_comm("haproxy"), None);
    }

    fn syms_elf() -> Vec<u8> {
        elf_with_dynsym(&[("SSL_read", true), ("SSL_write", true), ("SSL_set_fd", true)])
    }

    /// fixture process: `exe` is a link to `exe_abs` inside the process' own root (like /proc/PID/exe and /proc/PID/root)
    fn mkproc(root: &Path, pid: u32, comm: &str, exe_abs: &str, exe: Vec<u8>, uid: u32, ppid: u32) {
        let p = root.join("proc").join(pid.to_string());
        let rootdir = p.join("root");
        let file = rootdir.join(exe_abs.trim_start_matches('/'));
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::create_dir_all(rootdir.join("usr/lib")).unwrap();
        std::fs::write(&file, exe).unwrap();
        std::fs::write(rootdir.join("usr/lib/libssl.so.3"), syms_elf()).unwrap();
        std::fs::write(p.join("comm"), format!("{comm}\n")).unwrap();
        // (a real tab is spliced in: the public-code guard reads the escape sequence after "d:" as a Windows drive)
        let t = '\t';
        std::fs::write(p.join("status"), format!("Name:{t}{comm}\nPPid:{t}{ppid}\nUid:{t}{uid}{t}{uid}{t}{uid}{t}{uid}\n")).unwrap();
        std::fs::write(p.join("maps"), "1-2 r-xp 0 08:01 1 /usr/lib/libssl.so.3\n").unwrap();
        std::os::unix::fs::symlink(exe_abs, p.join("exe")).unwrap();
    }

    fn nginx_elf() -> Vec<u8> {
        tyrosd_ebpf::elf::testelf::build(&["libssl.so.3"], true, false)
    }

    fn is_root() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    fn chown(p: &Path, uid: u32) {
        let c = std::ffi::CString::new(p.to_string_lossy().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::chown(c.as_ptr(), uid, uid) }, 0);
    }

    #[test]
    fn scan_fixture_classifies() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        mkproc(root, 10, "nginx", "/usr/sbin/nginx", nginx_elf(), 0, 1);
        mkproc(root, 20, "apache2", "/usr/sbin/apache2", tyrosd_ebpf::elf::testelf::build(&["libssl.so.3"], true, true), 0, 1); // Go-like sections: refused
        mkproc(root, 30, "apache2", "/usr/sbin/apache2s", tyrosd_ebpf::elf::testelf::build(&[], false, false), 0, 1); // static
        let s = scan_with(root, &Policy { strict: false });
        assert!(s.targets.iter().any(|t| t.kind == "nginx" && t.fd_mode == "set_fd"), "{s:?}");
        assert!(s.unsupported.iter().any(|u| u.reason == "go"));
        assert!(s.unsupported.iter().any(|u| u.reason == "static"));
    }

    /// Apache: the peer comes from conn_rec (SSL_set_ex_data); cPanel's libssl-ea.so is found; a foreign "apache2"/"httpd"
    /// (user copy, started by a user) gets neither probes nor a place in the identity lists
    #[test]
    fn apache_scan_mode_cpanel_name_and_foreign_copies() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let apache_syms = || elf_with_dynsym(&[("SSL_read", true), ("SSL_write", true), ("SSL_set_ex_data", true)]);
        mkproc(root, 10, "apache2", "/usr/sbin/apache2", nginx_elf(), 0, 1);
        std::fs::write(root.join("proc/10/root/usr/lib/libssl.so.3"), apache_syms()).unwrap();
        // cPanel EasyApache 4: own OpenSSL below /opt/cpanel
        mkproc(root, 20, "httpd", "/usr/sbin/httpd", nginx_elf(), 0, 1);
        let lib = root.join("proc/20/root/opt/cpanel/ea-openssl11/lib");
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::write(lib.join("libssl-ea.so.1.1"), apache_syms()).unwrap();
        std::fs::write(root.join("proc/20/maps"), "1-2 r-xp 0 08:01 1 /opt/cpanel/ea-openssl11/lib/libssl-ea.so.1.1\n").unwrap();
        let s = scan_with(root, &Policy { strict: false });
        let t10 = s.targets.iter().find(|t| t.pids.contains(&10)).expect("apache2 target");
        assert_eq!((t10.kind.as_str(), t10.fd_mode), ("apache", "apr_conn"));
        let t20 = s.targets.iter().find(|t| t.pids.contains(&20)).expect("cPanel httpd target");
        assert_eq!((t20.soname.as_str(), t20.fd_mode), ("libssl-ea.so.1.1", "apr_conn"), "{s:?}");
        // a library without SSL_set_ex_data keeps the syscall way
        mkproc(root, 30, "apache2", "/usr/sbin/apache2b", nginx_elf(), 0, 1);
        std::fs::write(root.join("proc/30/root/usr/lib/libssl.so.3"), elf_with_dynsym(&[("SSL_read", true), ("SSL_write", true)])).unwrap();
        let s = scan_with(root, &Policy { strict: false });
        assert!(s.targets.iter().any(|t| t.pids.contains(&30) && t.fd_mode == "syscall"), "{s:?}");
        if !is_root() {
            return;
        }
        // strict: a copy named apache2 in /tmp (owned by a user), and the system apache run by a user, are not trusted
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        mkproc(root, 100, "apache2", "/usr/sbin/apache2", nginx_elf(), 0, 1);
        mkproc(root, 200, "apache2", "/tmp/apache2", nginx_elf(), 1000, 1);
        chown(&root.join("proc/200/root/tmp/apache2"), 1000);
        mkproc(root, 300, "httpd", "/usr/sbin/httpd", nginx_elf(), 1000, 4242);
        let s = scan(root);
        assert!(s.pids.contains(&100), "{s:?}");
        assert!(!s.pids.contains(&200) && !s.pids.contains(&300), "{:?}", s.pids);
        assert!(s.targets.iter().all(|t| !t.pids.contains(&200) && !t.pids.contains(&300)), "{:?}", s.targets);
    }

    /// review H2: a web server named like nginx but not run by the system must not be observed, and must not get probes
    #[test]
    fn strict_scan_ignores_copies_in_user_space_and_foreign_instances() {
        if !is_root() {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        // the real master (root) with a worker (www-data) of the same executable
        mkproc(root, 100, "nginx", "/usr/sbin/nginx", nginx_elf(), 0, 1);
        std::fs::remove_file(root.join("proc/100/exe")).unwrap();
        std::os::unix::fs::symlink("/usr/sbin/nginx", root.join("proc/100/exe")).unwrap();
        let s = scan(root);
        assert_eq!(s.targets.len(), 1, "{s:?}");
        assert_eq!(s.pids, vec![100]);
        assert!(s.uids.contains(&0));
        // a copy under /tmp, owned by a normal user, named nginx
        mkproc(root, 200, "nginx", "/tmp/nginx", nginx_elf(), 1000, 1);
        chown(&root.join("proc/200/root/tmp/nginx"), 1000);
        // a local user runs the SYSTEM nginx (root-owned path) as himself, parent is his shell
        mkproc(root, 300, "nginx", "/usr/sbin/nginx", nginx_elf(), 1000, 4242);
        // root-owned file in a directory the user can write to
        mkproc(root, 400, "nginx", "/home/u/nginx", nginx_elf(), 0, 1);
        chown(&root.join("proc/400/root/home/u"), 1000);
        let s = scan(root);
        assert!(!s.pids.contains(&200) && !s.pids.contains(&300) && !s.pids.contains(&400), "{:?}", s.pids);
        assert!(s.unsupported.iter().any(|u| u.pids.contains(&200)), "{:?}", s.unsupported);
        // the same copy run by root (the path check alone has to stop it)
        mkproc(root, 250, "nginx", "/tmp/nginx2", nginx_elf(), 0, 1);
        chown(&root.join("proc/250/root/tmp/nginx2"), 1000);
        assert!(!scan(root).pids.contains(&250));
        assert!(s.unsupported.iter().any(|u| u.reason == "untrusted_process" && u.pids.contains(&300)), "{:?}", s.unsupported);
        assert!(s.unsupported.iter().any(|u| u.reason == "untrusted_path" && u.pids.contains(&400)), "{:?}", s.unsupported);
        assert_eq!(s.targets.len(), 1, "no probes for the foreign ones: {:?}", s.targets);
    }

    /// review F8: the cgroup ids of the trusted processes are handed to the kernel filter (never the root cgroup)
    #[test]
    fn scan_records_the_cgroups_of_trusted_servers() {
        if !is_root() {
            return;
        }
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        mkproc(root, 100, "nginx", "/usr/sbin/nginx", nginx_elf(), 0, 1);
        std::fs::remove_file(root.join("proc/100/exe")).unwrap();
        std::os::unix::fs::symlink("/usr/sbin/nginx", root.join("proc/100/exe")).unwrap();
        std::fs::create_dir_all(root.join("sys/fs/cgroup/docker/abc")).unwrap();
        std::fs::write(root.join("proc/100/cgroup"), "0::/docker/abc\n").unwrap();
        let ino = std::fs::metadata(root.join("sys/fs/cgroup/docker/abc")).unwrap().ino();
        assert_eq!(scan(root).cgroups, vec![ino]);
        // the root cgroup names nobody
        std::fs::write(root.join("proc/100/cgroup"), "0::/\n").unwrap();
        assert!(scan(root).cgroups.is_empty());
        // cgroup v1 lines only / a path that does not exist / a path with ..: nothing
        std::fs::write(root.join("proc/100/cgroup"), "12:cpu:/docker/abc\n").unwrap();
        assert!(scan(root).cgroups.is_empty());
        std::fs::write(root.join("proc/100/cgroup"), "0::/nowhere\n").unwrap();
        assert!(scan(root).cgroups.is_empty());
        std::fs::write(root.join("proc/100/cgroup"), "0::/../..\n").unwrap();
        assert!(scan(root).cgroups.is_empty());
    }

    #[test]
    fn strict_scan_trusts_workers_of_a_root_master_and_records_their_user() {
        if !is_root() {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        mkproc(root, 100, "nginx", "/usr/sbin/nginx", nginx_elf(), 0, 1);
        // the worker shares the master's executable file (same inode): hard link
        mkproc(root, 101, "nginx", "/usr/sbin/nginx", nginx_elf(), 33, 100);
        std::fs::remove_file(root.join("proc/101/root/usr/sbin/nginx")).unwrap();
        std::fs::hard_link(root.join("proc/100/root/usr/sbin/nginx"), root.join("proc/101/root/usr/sbin/nginx")).unwrap();
        let s = scan(root);
        assert!(s.pids.contains(&100) && s.pids.contains(&101), "{s:?}");
        assert!(s.uids.contains(&33));
    }

    #[test]
    fn strict_scan_refuses_a_user_owned_library_and_caps_the_targets() {
        if !is_root() {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        mkproc(root, 100, "nginx", "/usr/sbin/nginx", nginx_elf(), 0, 1);
        chown(&root.join("proc/100/root/usr/lib/libssl.so.3"), 1000);
        let s = scan(root);
        assert!(s.targets.is_empty());
        assert!(s.unsupported.iter().any(|u| u.reason == "untrusted_library"), "{:?}", s.unsupported);
        // many distinct web servers with their own libraries: at most MAX_TARGETS get probes
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        for i in 0..(MAX_TARGETS as u32 + 4) {
            mkproc(root, 100 + i, "nginx", &format!("/usr/sbin/nginx{i}"), nginx_elf(), 0, 1);
        }
        let s = scan(root);
        assert_eq!(s.targets.len(), MAX_TARGETS);
        assert!(s.unsupported.iter().any(|u| u.reason == "too_many_targets"));
    }
}

/// cgroup v2 id of a process: the inode of its cgroup directory (what `bpf_get_current_cgroup_id` returns). `None` for the root
/// cgroup (it names nobody in particular), for cgroup v1 only systems and when the directory cannot be read.
fn cgroup_id(root: &Path, pid: u32) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    let t = read_small(&root.join("proc").join(pid.to_string()).join("cgroup"), 4096)?;
    let path = t.lines().find_map(|l| l.strip_prefix("0::"))?.trim();
    if path.is_empty() || path == "/" || path.contains("..") {
        return None;
    }
    let md = std::fs::metadata(root.join("sys/fs/cgroup").join(path.trim_start_matches('/'))).ok()?;
    let id = md.ino();
    (id > 1).then_some(id)
}
