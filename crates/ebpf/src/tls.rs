//! Stage T0: how readable would the TLS traffic of this server be without BPF – measurement only.
//!
//! Reads `/proc` (process names, `maps`, `exe`), the ELF headers of the program files (`DT_NEEDED`; never executed, no
//! `ldd`), the listener list of the inventory (UDP 443) and the kTLS counters. Nothing is changed, nothing is sent
//! except the small summary in the inventory. Cheap (one `comm` read per process, a few KiB per web server); the agent
//! runs it at most every 6 hours.

use crate::elf;
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

const MAX_PIDS: usize = 20000;
const MAX_SERVERS: usize = 32;
const MAX_MAPS: u64 = 4 << 20;
/// ports on which a program probably terminates TLS itself (heuristic, only for Go/Node/Java)
const TLS_PORTS: [u16; 4] = [443, 4443, 8443, 9443];

/// A listening socket from the inventory (only what is needed)
#[derive(Clone, Debug)]
pub struct Listen {
    pub proto: String,
    pub port: u16,
    pub pid: u32,
}

#[derive(Serialize, Debug, Clone, PartialEq, Default)]
pub struct LibInfo {
    /// e.g. `libssl.so.3`
    pub soname: String,
    /// part after `.so.`, e.g. `3`, `1.1`, `1.0.0`
    pub version: String,
    /// openssl (OpenSSL or compatible, same name) | gnutls | nss | wolfssl | mbedtls
    pub family: String,
    /// needed (named in the program file) | maps (loaded by a module, e.g. mod_ssl)
    pub source: String,
}

#[derive(Serialize, Debug, Clone, PartialEq, Default)]
pub struct WebServer {
    /// nginx | apache | haproxy | caddy | litespeed | lighttpd | h2o
    pub kind: String,
    /// package version (filled in from the inventory; empty = unknown)
    pub version: String,
    pub exe: String,
    pub processes: usize,
    /// dynamic | static | unknown
    pub binary_linkage: String,
    pub libssl: Option<LibInfo>,
    /// kTLS is in use on this host (counters of /proc/net/tls_stat; not per web server)
    pub ktls: bool,
    /// this server has a UDP socket on port 443 (HTTP/3 / QUIC)
    pub http3_udp443: bool,
}

#[derive(Serialize, Debug, Clone, PartialEq, Default)]
pub struct Other {
    /// go | node | java
    pub kind: String,
    pub process: String,
    pub pid: u32,
    pub port: u16,
    pub binary_linkage: String,
    pub libssl: Option<LibInfo>,
}

#[derive(Serialize, Debug, Clone, PartialEq, Default)]
pub struct Ktls {
    /// the kernel module `tls` is loaded
    pub module: bool,
    /// /proc/net/tls_stat exists (kernel with kTLS)
    pub stat: bool,
    /// counters show kTLS connections (current or since boot)
    pub in_use: bool,
}

#[derive(Serialize, Debug, Clone, PartialEq, Default)]
pub struct Summary {
    /// nginx/Apache servers found
    pub nginx_apache: usize,
    /// of them with a dynamic OpenSSL-family library (readable by a later uprobe plan)
    pub nginx_apache_dynamic_openssl: usize,
}

#[derive(Serialize, Debug, Clone, PartialEq, Default)]
pub struct TlsProbe {
    pub v: u32,
    pub scanned_at: i64,
    pub webservers: Vec<WebServer>,
    pub go_node_java: Vec<Other>,
    pub ktls: Ktls,
    pub summary: Summary,
}

fn read_small(p: &Path, max: u64) -> Option<String> {
    let mut s = String::new();
    std::fs::File::open(p).ok()?.take(max).read_to_string(&mut s).ok()?;
    Some(s)
}

/// Kind of web server from the program name
pub fn web_kind(name: &str) -> Option<&'static str> {
    Some(match name {
        "nginx" => "nginx",
        "apache2" | "httpd" | "httpd.event" | "httpd.worker" | "httpd.prefork" => "apache",
        "haproxy" => "haproxy",
        "caddy" => "caddy",
        "litespeed" | "lshttpd" | "openlitespeed" => "litespeed",
        "lighttpd" => "lighttpd",
        "h2o" => "h2o",
        _ => return None,
    })
}

/// TLS library from a file name (`libssl.so.3`): (family, version)
pub fn lib_of(file: &str) -> Option<(&'static str, String)> {
    let fam = if file.starts_with("libssl.so.") {
        "openssl"
    } else if file.starts_with("libgnutls.so.") {
        "gnutls"
    } else if file.starts_with("libssl3.so") || file.starts_with("libnss3.so") {
        "nss"
    } else if file.starts_with("libwolfssl.so.") {
        "wolfssl"
    } else if file.starts_with("libmbedtls.so.") {
        "mbedtls"
    } else {
        return None;
    };
    let ver = file.split_once(".so.").map(|x| x.1).unwrap_or("").to_string();
    Some((fam, ver))
}

fn lib_info(file: &str, source: &str) -> Option<LibInfo> {
    let (family, version) = lib_of(file)?;
    // nothing but printable characters is kept (the name comes from a foreign file)
    let ok = file.len() <= 64 && file.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-' || b == b'+');
    ok.then(|| LibInfo { soname: file.to_string(), version, family: family.into(), source: source.into() })
}

/// TLS libraries that a process has mapped (file names from `/proc/<pid>/maps`)
pub fn mapped_libs(maps: &str) -> Vec<String> {
    let mut v: Vec<String> = maps
        .lines()
        .filter_map(|l| l.splitn(6, char::is_whitespace).nth(5))
        .filter_map(|p| p.trim().rsplit('/').next())
        .filter(|n| lib_of(n).is_some())
        .map(|n| n.to_string())
        .collect();
    v.sort();
    v.dedup();
    v
}

fn pick(libs: Vec<LibInfo>) -> Option<LibInfo> {
    // OpenSSL family first
    libs.iter().find(|l| l.family == "openssl").cloned().or_else(|| libs.into_iter().next())
}

/// Linkage and TLS library of one running program (`proc_dir` = `<root>/proc/<pid>`)
fn inspect(proc_dir: &Path, pids_for_maps: &[u32], root: &Path) -> (String, Option<LibInfo>, bool) {
    let exe = std::fs::File::open(proc_dir.join("exe")).ok().and_then(|f| elf::read(&f));
    let mut libs: Vec<LibInfo> = Vec::new();
    let (linkage, go) = match &exe {
        Some(e) => {
            for n in &e.needed {
                if let Some(l) = lib_info(n, "needed") {
                    libs.push(l);
                }
            }
            (if e.has_interp { "dynamic" } else { "static" }.to_string(), e.go)
        }
        None => ("unknown".to_string(), false),
    };
    for pid in pids_for_maps.iter().take(4) {
        if let Some(m) = read_small(&root.join("proc").join(pid.to_string()).join("maps"), MAX_MAPS) {
            for n in mapped_libs(&m) {
                if let Some(l) = lib_info(&n, "maps") {
                    if !libs.iter().any(|x| x.soname == l.soname) {
                        libs.push(l);
                    }
                }
            }
        }
    }
    (linkage, pick(libs), go)
}

/// kTLS hints: module list and counters
pub fn ktls(root: &Path) -> Ktls {
    let module = read_small(&root.join("proc/modules"), 1 << 20).is_some_and(|s| s.lines().any(|l| l.split_whitespace().next() == Some("tls")));
    let stat = read_small(&root.join("proc/net/tls_stat"), 64 << 10);
    let in_use = stat.as_deref().is_some_and(|s| {
        s.lines().any(|l| {
            let mut it = l.split_whitespace();
            let (k, v) = (it.next().unwrap_or(""), it.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0));
            v > 0 && (k.contains("TxSw") || k.contains("RxSw") || k.contains("TxDevice") || k.contains("RxDevice"))
        })
    });
    Ktls { module, stat: stat.is_some(), in_use }
}

/// The measurement. `root` = "/" in production (tests: file system dummy); `listeners` from the inventory.
pub fn probe(root: &Path, listeners: &[Listen], now: i64) -> TlsProbe {
    let mut out = TlsProbe { v: 1, scanned_at: now, ktls: ktls(root), ..Default::default() };
    // all processes: name only
    let mut groups: BTreeMap<(String, u64, u64), (WebServer, Vec<u32>)> = BTreeMap::new();
    let mut by_pid: BTreeMap<u32, String> = BTreeMap::new();
    let Ok(rd) = std::fs::read_dir(root.join("proc")) else { return out };
    for ent in rd.flatten().take(MAX_PIDS) {
        let Some(pid) = ent.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let Some(comm) = read_small(&ent.path().join("comm"), 64) else { continue };
        let comm = comm.trim().to_string();
        by_pid.insert(pid, comm.clone());
        let Some(kind) = web_kind(&comm) else { continue };
        let exe_path = ent.path().join("exe");
        let Ok(md) = std::fs::metadata(&exe_path) else { continue };
        #[cfg(unix)]
        let key = {
            use std::os::unix::fs::MetadataExt;
            (kind.to_string(), md.dev(), md.ino())
        };
        let g = groups.entry(key).or_insert_with(|| {
            let shown = std::fs::read_link(&exe_path).map(|p| p.to_string_lossy().trim_end_matches(" (deleted)").to_string()).unwrap_or_default();
            (WebServer { kind: kind.into(), exe: shown, ..Default::default() }, Vec::new())
        });
        g.1.push(pid);
    }
    let udp443: Vec<u32> = listeners.iter().filter(|l| l.proto.starts_with("udp") && l.port == 443).map(|l| l.pid).collect();
    for ((_, _, _), (mut ws, mut pids)) in groups {
        pids.sort_unstable();
        ws.processes = pids.len();
        let (linkage, lib, _) = inspect(&root.join("proc").join(pids[0].to_string()), &pids, root);
        ws.binary_linkage = linkage;
        ws.libssl = lib;
        ws.ktls = out.ktls.in_use;
        ws.http3_udp443 = pids.iter().any(|p| udp443.contains(p));
        if out.webservers.len() < MAX_SERVERS {
            out.webservers.push(ws);
        }
    }
    // Go/Node/Java that listen on a TLS-like port themselves (and are no web server of the list above)
    let mut seen = std::collections::BTreeSet::new();
    for l in listeners.iter().filter(|l| l.proto.starts_with("tcp") && TLS_PORTS.contains(&l.port) && l.pid > 0) {
        if out.go_node_java.len() >= MAX_SERVERS || !seen.insert(l.pid) {
            continue;
        }
        let comm = by_pid.get(&l.pid).cloned().unwrap_or_default();
        if web_kind(&comm).is_some() {
            continue;
        }
        let dir = root.join("proc").join(l.pid.to_string());
        let (linkage, lib, go) = inspect(&dir, &[l.pid], root);
        let kind = match comm.as_str() {
            "node" | "nodejs" => "node",
            "java" => "java",
            _ if go => "go",
            _ => continue,
        };
        out.go_node_java.push(Other { kind: kind.into(), process: comm, pid: l.pid, port: l.port, binary_linkage: linkage, libssl: lib });
    }
    out.webservers.sort_by(|a, b| a.kind.cmp(&b.kind).then(a.exe.cmp(&b.exe)));
    let na: Vec<&WebServer> = out.webservers.iter().filter(|w| w.kind == "nginx" || w.kind == "apache").collect();
    out.summary = Summary {
        nginx_apache: na.len(),
        nginx_apache_dynamic_openssl: na.iter().filter(|w| w.libssl.as_ref().is_some_and(|l| l.family == "openssl")).count(),
    };
    out
}

/// Fill in the program versions from the package list of the inventory (`(name, version)`); no program is started.
pub fn fill_versions(p: &mut TlsProbe, packages: &[(String, String)]) {
    for w in &mut p.webservers {
        let names: &[&str] = match w.kind.as_str() {
            "nginx" => &["nginx", "nginx-full", "nginx-light", "nginx-core", "nginx-extras", "nginx-mainline"],
            "apache" => &["apache2", "httpd"],
            "haproxy" => &["haproxy"],
            "caddy" => &["caddy"],
            "litespeed" => &["openlitespeed", "litespeed", "lsws"],
            "lighttpd" => &["lighttpd"],
            "h2o" => &["h2o"],
            _ => &[],
        };
        if let Some((_, v)) = packages.iter().find(|(n, _)| names.contains(&n.as_str())) {
            w.version = v.chars().take(64).collect();
        }
    }
}

/// One line per server for the "has anything changed?" fingerprint of the inventory
pub fn fingerprint(v: &serde_json::Value) -> String {
    let mut s = String::new();
    for w in v["webservers"].as_array().into_iter().flatten() {
        s.push_str(&format!(
            "{}:{}:{}:{}:{};",
            w["kind"].as_str().unwrap_or(""),
            w["binary_linkage"].as_str().unwrap_or(""),
            w["libssl"]["soname"].as_str().unwrap_or(""),
            w["http3_udp443"].as_bool().unwrap_or(false),
            w["version"].as_str().unwrap_or("")
        ));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::testelf::build;
    use std::fs;

    fn proc_with(root: &Path, pid: u32, comm: &str, elf: &[u8], maps: &str) {
        let d = root.join("proc").join(pid.to_string());
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("comm"), format!("{comm}\n")).unwrap();
        fs::write(d.join("exe"), elf).unwrap();
        fs::write(d.join("maps"), maps).unwrap();
    }

    #[test]
    fn names_and_libs() {
        assert_eq!(web_kind("nginx"), Some("nginx"));
        assert_eq!(web_kind("httpd"), Some("apache"));
        assert_eq!(web_kind("bash"), None);
        assert_eq!(lib_of("libssl.so.3"), Some(("openssl", "3".into())));
        assert_eq!(lib_of("libssl.so.1.1"), Some(("openssl", "1.1".into())));
        assert_eq!(lib_of("libgnutls.so.30"), Some(("gnutls", "30".into())));
        assert_eq!(lib_of("libcrypto.so.3"), None);
        let maps = "7f00-7f01 r-xp 00000000 08:01 12 /usr/lib/x86_64-linux-gnu/libssl.so.3\n7f02-7f03 r--p 0 08:01 13 /lib/libc.so.6\n7f04-7f05 r--p 0 00:00 0\n7f06-7f07 r-xp 0 08:01 14 /usr/lib/libssl.so.3\n";
        assert_eq!(mapped_libs(maps), vec!["libssl.so.3"]);
        assert!(lib_info("libssl.so.3\n;rm", "x").is_none(), "unprintable/odd names are dropped");
    }

    #[test]
    fn nginx_dynamic_openssl_and_http3() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        let nginx = build(&["libssl.so.3", "libcrypto.so.3", "libc.so.6"], true, false);
        proc_with(r, 100, "nginx", &nginx, "");
        proc_with(r, 101, "nginx", &[], "");
        fs::remove_file(r.join("proc/101/exe")).unwrap();
        fs::hard_link(r.join("proc/100/exe"), r.join("proc/101/exe")).unwrap(); // worker: same program file
        proc_with(r, 200, "bash", &[], "");
        let l = vec![Listen { proto: "udp".into(), port: 443, pid: 101 }, Listen { proto: "tcp".into(), port: 443, pid: 100 }];
        let p = probe(r, &l, 1);
        assert_eq!(p.webservers.len(), 1, "one entry per program file");
        let w = &p.webservers[0];
        assert_eq!((w.kind.as_str(), w.processes, w.binary_linkage.as_str()), ("nginx", 2, "dynamic"));
        assert_eq!(w.libssl.as_ref().unwrap().soname, "libssl.so.3");
        assert_eq!(w.libssl.as_ref().unwrap().source, "needed");
        assert!(w.http3_udp443);
        assert_eq!(p.summary, Summary { nginx_apache: 1, nginx_apache_dynamic_openssl: 1 });
        let mut p = p;
        fill_versions(&mut p, &[("nginx".into(), "1.24.0-2".into())]);
        assert_eq!(p.webservers[0].version, "1.24.0-2");
    }

    #[test]
    fn apache_gets_libssl_from_maps() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        proc_with(r, 300, "apache2", &build(&["libc.so.6"], true, false), "7f-80 r-xp 0 08:01 5 /usr/lib/x86_64-linux-gnu/libssl.so.1.1\n");
        let p = probe(r, &[], 1);
        let w = &p.webservers[0];
        assert_eq!(w.kind, "apache");
        let l = w.libssl.as_ref().unwrap();
        assert_eq!((l.soname.as_str(), l.version.as_str(), l.source.as_str()), ("libssl.so.1.1", "1.1", "maps"));
        assert!(!w.http3_udp443);
    }

    #[test]
    fn static_caddy_and_go_service() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        proc_with(r, 400, "caddy", &build(&[], false, true), "");
        proc_with(r, 500, "myapi", &build(&[], false, true), "");
        proc_with(r, 600, "node", &build(&["libstdc++.so.6"], true, false), "");
        proc_with(r, 700, "python3", &build(&[], false, false), "");
        let l = ["myapi:500:8443", "node:600:443", "python3:700:443"].iter().map(|s| {
            let x: Vec<&str> = s.split(':').collect();
            Listen { proto: "tcp".into(), port: x[2].parse().unwrap(), pid: x[1].parse().unwrap() }
        }).collect::<Vec<_>>();
        let p = probe(r, &l, 1);
        assert_eq!(p.webservers[0].binary_linkage, "static");
        assert!(p.webservers[0].libssl.is_none());
        assert_eq!(p.summary.nginx_apache, 0);
        let kinds: Vec<&str> = p.go_node_java.iter().map(|o| o.kind.as_str()).collect();
        assert_eq!(kinds, vec!["go", "node"], "python (no Go, no node/java) is not listed");
        assert_eq!(p.go_node_java[0].binary_linkage, "static");
    }

    #[test]
    fn ktls_hints() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        assert_eq!(ktls(r), Ktls::default());
        fs::create_dir_all(r.join("proc/net")).unwrap();
        fs::write(r.join("proc/modules"), "tls 118784 0 - Live 0x0000\nnf_tables 1 0 - Live 0x0\n").unwrap();
        fs::write(r.join("proc/net/tls_stat"), "TlsCurrTxSw                     0\nTlsTxSw                         0\nTlsDecryptError                 5\n").unwrap();
        assert_eq!(ktls(r), Ktls { module: true, stat: true, in_use: false });
        fs::write(r.join("proc/net/tls_stat"), "TlsCurrTxSw                     3\n").unwrap();
        assert!(ktls(r).in_use);
    }

    #[test]
    fn broken_inputs_do_not_break_the_scan() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        // no proc at all
        assert!(probe(r, &[], 1).webservers.is_empty());
        // web server whose program file is garbage / empty
        proc_with(r, 1, "nginx", b"garbage garbage", "");
        proc_with(r, 2, "haproxy", &[], "");
        let p = probe(r, &[], 1);
        assert!(p.webservers.iter().all(|w| w.binary_linkage == "unknown" && w.libssl.is_none()));
        assert_eq!(p.webservers.len(), 2);
    }

    #[test]
    fn json_and_fingerprint() {
        let mut p = TlsProbe { v: 1, ..Default::default() };
        p.webservers.push(WebServer { kind: "nginx".into(), binary_linkage: "dynamic".into(), libssl: Some(LibInfo { soname: "libssl.so.3".into(), ..Default::default() }), ..Default::default() });
        let v = serde_json::to_value(&p).unwrap();
        assert_eq!(v["webservers"][0]["libssl"]["soname"], "libssl.so.3");
        assert!(v["go_node_java"].as_array().unwrap().is_empty());
        assert!(fingerprint(&v).contains("nginx:dynamic:libssl.so.3"));
    }
}
