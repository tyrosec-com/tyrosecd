//! Running programs that do not come from the package manager (self-compiled Apache/PHP/MySQL under /opt or
//! /users, Node via nvm, snaps …) with product and version – for vulnerability matching in the central server
//! (NVD). Read only, **never executes** a program: the version comes from
//! 1. the version string compiled into the program (`Apache/2.4.41`, `nginx/1.25.3`, `X-Powered-By: PHP/8.4.27`,
//!    the Node.js release URL),
//! 2. the install path (`/users/apache2.4.41/bin/httpd`, `/opt/php-8.4.27/sbin/php-fpm`, `…/node/v20.19.5/bin/node`),
//! 3. for snaps: `meta/snap.yaml` of the snap revision.
//!
//! Go programs (Grafana plugins, Traefik, MinIO, own tools …) additionally report their modules and Go version from the
//! build information compiled into every Go binary (ecosystem `Go`, matched by OSV).
//!
//! Results are cached per (path, size, modification time): a program is read at most once while it is unchanged.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::sync::Mutex;

use crate::software::Package;

/// Ecosystem name of these entries in the inventory (matched against NVD by the central server)
pub const ECOSYSTEM: &str = "Binary";
/// Largest program that is searched for a version string
const MAX_READ: u64 = 160 << 20;
const MAX_ENTRIES: usize = 200;

/// Products recognised by program name: (names of the program file, product, marker before the version in the binary)
const PRODUCTS: &[(&[&str], &str, &[&str])] = &[
    (&["httpd", "apache2"], "apache-httpd", &["Apache/"]),
    (&["nginx"], "nginx", &["nginx/"]),
    (&["php-fpm", "php", "php-cgi", "lsphp", "frankenphp"], "php", &["X-Powered-By: PHP/"]),
    (&["mysqld"], "mysql", &[]),
    (&["mariadbd"], "mariadb", &[]),
    (&["memcached"], "memcached", &[]),
    (&["redis-server"], "redis", &[]),
    (&["valkey-server"], "valkey", &[]),
    (&["node", "nodejs"], "nodejs", &["nodejs.org/download/release/v"]),
    (&["postgres", "postmaster"], "postgresql", &[]),
    (&["haproxy"], "haproxy", &[]),
    (&["squid"], "squid", &[]),
    (&["exim", "exim4"], "exim", &[]),
    (&["dovecot"], "dovecot", &[]),
    (&["traefik"], "traefik", &[]),
    (&["caddy"], "caddy", &[]),
    (&["grafana", "grafana-server"], "grafana", &[]),
    (&["prometheus"], "prometheus", &[]),
    (&["minio"], "minio", &[]),
    (&["gitea"], "gitea", &[]),
    (&["jenkins"], "jenkins", &[]),
    (&["vault"], "vault", &[]),
    // Go programs and runtimes (Plan Abdeckung P1, c1/c2): the version comes from the Go build information (`go_product_version`)
    // or the install path; the program name alone identifies the product
    (&["loki", "promtail"], "loki", &[]),
    (&["tempo"], "tempo", &[]),
    (&["alloy"], "alloy", &[]),
    (&["mattermost"], "mattermost", &[]),
    (&["node_exporter"], "node_exporter", &[]),
    (&["jaeger-all-in-one", "jaeger-query", "jaeger-collector"], "jaeger", &[]),
    (&["dockerd"], "docker-engine", &[]),
    (&["containerd"], "containerd", &[]),
    // interpreters installed outside the package manager (pyenv, tarballs): version only from the install path
    (&["python", "python3"], "python", &[]),
];

/// Snaps with a known product (snap name → product)
const SNAPS: &[(&str, &str)] = &[("cups", "cups"), ("lxd", "lxd"), ("snapd", "snapd"), ("nextcloud", "nextcloud"), ("microk8s", "kubernetes"), ("certbot", "certbot")];

fn base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// Product for a program name; also `php8.3-fpm`, `php-fpm8.4`, `httpd.worker`
pub fn product_of(exe: &str) -> Option<(&'static str, &'static [&'static str])> {
    let b = base(exe);
    let norm: String = b.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.').to_string();
    let norm = norm.replace(|c: char| c.is_ascii_digit() || c == '.', "");
    for (names, prod, markers) in PRODUCTS {
        if names.iter().any(|n| *n == b || *n == norm || b.split('.').next() == Some(n)) {
            return Some((prod, markers));
        }
    }
    None
}

/// x.y.z (each part digits, at least three parts) at the start of `s`
fn version_at(s: &str) -> Option<String> {
    let v: String = s.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let v = v.trim_end_matches('.');
    let parts: Vec<&str> = v.split('.').collect();
    (parts.len() >= 3 && parts.len() <= 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 5)).then(|| v.to_string())
}

/// Version from the install path: a directory component that contains x.y.z (`apache2.4.41`, `php-8.4.27`, `v20.19.5`)
pub fn version_from_path(exe: &str) -> Option<String> {
    let dir = exe.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    for comp in dir.split('/').rev() {
        // first digit sequence that forms x.y.z; "apache2.4.41" → "2.4.41"
        for (i, _) in comp.char_indices().filter(|(_, c)| c.is_ascii_digit()) {
            if i > 0 && comp.as_bytes()[i - 1].is_ascii_digit() {
                continue;
            }
            if let Some(v) = version_at(&comp[i..]) {
                return Some(v);
            }
        }
    }
    None
}

/// Version string compiled into the program after one of the markers
pub fn version_in_bytes(data: &[u8], markers: &[&str]) -> Option<String> {
    for m in markers {
        let mb = m.as_bytes();
        let mut start = 0;
        while let Some(pos) = find(&data[start..], mb) {
            let at = start + pos + mb.len();
            let tail = &data[at..data.len().min(at + 24)];
            if let Some(v) = std::str::from_utf8(&tail[..tail.iter().position(|b| !(b.is_ascii_digit() || *b == b'.')).unwrap_or(tail.len())]).ok().and_then(version_at) {
                return Some(v);
            }
            start = at;
        }
    }
    None
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    h.windows(n.len()).position(|w| w == n)
}

fn read_file(path: &str) -> Option<Vec<u8>> {
    let f = std::fs::File::open(path).ok()?;
    if f.metadata().ok()?.len() > MAX_READ {
        return None;
    }
    let mut data = Vec::new();
    f.take(MAX_READ).read_to_end(&mut data).ok()?;
    Some(data)
}

fn uvarint(b: &[u8]) -> Option<(usize, usize)> {
    let mut v: usize = 0;
    for (i, x) in b.iter().enumerate().take(9) {
        v |= ((x & 0x7f) as usize) << (7 * i);
        if x & 0x80 == 0 {
            return Some((v, i + 1));
        }
    }
    None
}

/// Everything the Go build information holds that matters here
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GoInfo {
    /// Go toolchain version without the `go` prefix (`1.22.3`)
    pub go: String,
    /// dependencies (`dep`, replacements `=>` win)
    pub deps: Vec<(String, String)>,
    /// main module `mod <path> <version>` (version may be `(devel)`)
    pub main: Option<(String, String)>,
    /// `-X <package>.<Name>=<value>` pairs of `-ldflags`
    pub xflags: Vec<(String, String)>,
}

/// `-ldflags=...` value → the `-X pkg.Name=value` pairs (quotes around the whole value or a single pair allowed)
pub fn parse_ldflags(v: &str) -> Vec<(String, String)> {
    let v = v.trim().trim_matches(|c| c == '"' || c == '\'');
    let toks: Vec<&str> = v.split_whitespace().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        let t = toks[i];
        let pair = if t == "-X" { i += 1; toks.get(i).copied() } else { t.strip_prefix("-X").filter(|r| !r.is_empty()) };
        if let Some((k, val)) = pair.map(|p| p.trim_matches(|c| c == '"' || c == '\'')).and_then(|p| p.split_once('=')) {
            if out.len() < 40 {
                out.push((k.to_string(), val.trim_matches(|c| c == '"' || c == '\'').to_string()));
            }
        }
        i += 1;
    }
    out
}

/// Go build information (Go ≥ 1.18, inline strings): (Go version, [(module, version)]) – the main module is left
/// out, replacements (`=>`) win
pub fn go_buildinfo(data: &[u8]) -> Option<(String, Vec<(String, String)>)> {
    go_info(data).map(|g| (g.go, g.deps))
}

/// Version of a pseudo-version (`v0.0.0-20240101123456-abcdef123456`) or `(devel)`: not a release
fn release_tag(v: &str) -> Option<String> {
    let v = v.trim();
    if v.is_empty() || v == "(devel)" || regex_pseudo(v) {
        return None;
    }
    version_at(v.trim_start_matches('v')).filter(|_| v.starts_with('v') || v.starts_with(|c: char| c.is_ascii_digit()))
}

/// `…-<14 digits>-<12 hex>` at the end
fn regex_pseudo(v: &str) -> bool {
    let mut it = v.rsplitn(3, '-');
    match (it.next(), it.next()) {
        (Some(h), Some(ts)) => h.len() == 12 && h.bytes().all(|b| b.is_ascii_hexdigit()) && ts.rsplit('.').next().is_some_and(|t| t.len() == 14 && t.bytes().all(|b| b.is_ascii_digit())),
        _ => false,
    }
}

/// Product version from a Go binary: (1) main module version if it is a release tag, (2) `-X …Version=` of the linker flags
/// (`…/version.Version`, `main.version`, `main.Version`); otherwise `None` (the caller falls back to the install path)
pub fn go_product_version(g: &GoInfo) -> Option<String> {
    if let Some(v) = g.main.as_ref().and_then(|(_, v)| release_tag(v)) {
        return Some(v);
    }
    g.xflags
        .iter()
        .filter(|(k, _)| k.ends_with(".Version") || k.ends_with(".version"))
        .find_map(|(_, v)| version_at(v.trim().trim_start_matches('v')))
}

/// Parsed Go build information (see `go_buildinfo`)
pub fn go_info(data: &[u8]) -> Option<GoInfo> {
    let pos = find(data, b"\xff Go buildinf:")?;
    let h = &data[pos..];
    if h.len() < 34 || h[15] & 2 == 0 {
        return None;
    }
    let mut i = 32;
    let (vl, n) = uvarint(&h[i..])?;
    i += n;
    let ver = std::str::from_utf8(h.get(i..i + vl)?).ok()?.to_string();
    i += vl;
    let (ml, n) = uvarint(&h[i..])?;
    i += n;
    let mut mi = h.get(i..i + ml)?;
    // 16-byte sentinels before and after the module text
    if mi.len() >= 33 && mi[mi.len() - 17] == b'\n' {
        mi = &mi[16..mi.len() - 16];
    }
    let text = String::from_utf8_lossy(mi);
    let mut deps: Vec<(String, String)> = Vec::new();
    let mut main = None;
    let mut xflags = Vec::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        match f.first() {
            Some(&"mod") if f.len() >= 3 => main = Some((f[1].to_string(), f[2].to_string())),
            Some(&"build") if f.len() >= 2 => {
                if let Some(v) = f[1].strip_prefix("-ldflags=") {
                    xflags.extend(parse_ldflags(v));
                }
            }
            Some(&"dep") if f.len() >= 3 => deps.push((f[1].to_string(), f[2].to_string())),
            Some(&"=>") if f.len() >= 3 && !deps.is_empty() && f[2].starts_with('v') => {
                let last = deps.len() - 1;
                deps[last] = (f[1].to_string(), f[2].to_string());
            }
            _ => {}
        }
    }
    let gov = ver.split_whitespace().next()?.strip_prefix("go")?.to_string();
    Some(GoInfo { go: gov, deps, main, xflags })
}

/// Go version + modules of a program as packages (ecosystem `Go`)
pub fn go_packages(data: &[u8], exe: &str) -> Vec<Package> {
    let Some(info) = go_info(data) else { return Vec::new() };
    let (gov, deps) = (info.go.clone(), info.deps.clone());
    let mut out = Vec::new();
    // the main module (the program itself) with its release version – OSV knows e.g. `github.com/mattermost/mattermost/server/v8`
    if let (Some((path, _)), Some(v)) = (info.main.as_ref(), go_product_version(&info)) {
        out.push(Package { ecosystem: "Go".into(), name: path.clone(), version: v, source: "go-binary".into(), location: exe.into(), installed: None });
    }
    if gov.split('.').count() >= 2 && gov.chars().all(|c| c.is_ascii_digit() || c == '.') {
        out.push(Package { ecosystem: "Go".into(), name: "stdlib".into(), version: gov, source: "go-binary".into(), location: exe.into(), installed: None });
    }
    for (m, v) in deps.into_iter().take(500) {
        out.push(Package { ecosystem: "Go".into(), name: m, version: v.trim_start_matches('v').to_string(), source: "go-binary".into(), location: exe.into(), installed: None });
    }
    out
}

/// Snap: /snap/<name>/<revision>/… → (product, version from meta/snap.yaml)
pub fn snap_of(exe: &str) -> Option<(String, String)> {
    let rest = exe.strip_prefix("/snap/")?;
    let mut it = rest.split('/');
    let (name, rev) = (it.next()?, it.next()?);
    let prod = SNAPS.iter().find(|(s, _)| *s == name)?.1;
    let yaml = std::fs::read_to_string(format!("/snap/{name}/{rev}/meta/snap.yaml")).ok()?;
    let v = yaml.lines().find_map(|l| l.strip_prefix("version:"))?.trim().trim_matches(['\'', '"']).to_string();
    (!v.is_empty() && v.len() < 40).then(|| (prod.to_string(), v))
}

/// Files owned by the package manager (dpkg file lists, apk database); rpm via `rpm -qf` is avoided – on rpm systems
/// only paths outside the system folders count as unpackaged
fn packaged_files() -> HashSet<String> {
    let mut s = HashSet::new();
    if let Ok(rd) = std::fs::read_dir("/var/lib/dpkg/info") {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().ends_with(".list") {
                if let Ok(t) = std::fs::read_to_string(e.path()) {
                    s.extend(t.lines().filter(|l| l.contains("/bin/") || l.contains("/sbin/") || l.contains("/lib")).map(String::from));
                }
            }
        }
    }
    if let Ok(t) = std::fs::read_to_string("/lib/apk/db/installed") {
        let mut dir = String::new();
        for l in t.lines() {
            if let Some(d) = l.strip_prefix("F:") {
                dir = format!("/{d}");
            } else if let Some(f) = l.strip_prefix("R:") {
                s.insert(format!("{dir}/{f}"));
            }
        }
    }
    s
}

/// System folders whose programs come from the package manager on rpm systems (no file list read)
fn system_path(p: &str) -> bool {
    ["/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/bin/", "/sbin/", "/lib/", "/lib64/"].iter().any(|d| p.starts_with(d))
}

/// Go build information of a program too big to read completely (`MAX_READ`, e.g. Vault with ~480 MB): the ELF64 section
/// table is read (at most 512 sections) and only the `.go.buildinfo` section itself (at most 2 MiB), never the whole file.
/// The section starts with the build information magic, so `go_info` works on the returned window.
fn go_section(path: &str) -> Option<Vec<u8>> {
    use std::io::{Seek, SeekFrom};
    let mut f = std::fs::File::open(path).ok()?;
    let len = f.metadata().ok().filter(|m| m.is_file())?.len();
    let mut h = [0u8; 64];
    f.read_exact(&mut h).ok()?;
    // ELF, 64 bit, little endian
    if &h[..4] != b"\x7fELF" || h[4] != 2 || h[5] != 1 {
        return None;
    }
    let u64at = |b: &[u8], o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
    let u32at = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    let u16at = |b: &[u8], o: usize| u16::from_le_bytes(b[o..o + 2].try_into().unwrap()) as u64;
    let (shoff, shentsize, shnum, shstrndx) = (u64at(&h, 0x28), u16at(&h, 0x3A), u16at(&h, 0x3C), u16at(&h, 0x3E));
    if shentsize < 64 || shentsize > 256 || shnum == 0 || shnum > 512 || shstrndx >= shnum || shoff.checked_add(shnum * shentsize)? > len {
        return None;
    }
    f.seek(SeekFrom::Start(shoff)).ok()?;
    let mut table = vec![0u8; (shnum * shentsize) as usize];
    f.read_exact(&mut table).ok()?;
    let sec = |i: u64| {
        let b = &table[(i * shentsize) as usize..];
        (u32at(b, 0) as usize, u64at(b, 0x18), u64at(b, 0x20))
    };
    let (_, stroff, strsize) = sec(shstrndx);
    if strsize == 0 || strsize > (1 << 20) || stroff.checked_add(strsize)? > len {
        return None;
    }
    f.seek(SeekFrom::Start(stroff)).ok()?;
    let mut names = vec![0u8; strsize as usize];
    f.read_exact(&mut names).ok()?;
    for i in 0..shnum {
        let (name, off, size) = sec(i);
        let n = names.get(name..)?;
        if n.starts_with(b".go.buildinfo\0") && size >= 64 && off.checked_add(size)? <= len {
            f.seek(SeekFrom::Start(off)).ok()?;
            let mut w = vec![0u8; size.min(2 << 20) as usize];
            f.read_exact(&mut w).ok()?;
            return Some(w);
        }
    }
    None
}

type Found = (Option<(String, String, String)>, Vec<Package>);
static CACHE: Mutex<Option<HashMap<(String, u64, i64), Found>>> = Mutex::new(None);

/// (product, version, how) and Go modules for one program file
fn identify(exe: &str) -> Found {
    if let Some((p, v)) = snap_of(exe) {
        return (Some((p, v, "snap".into())), Vec::new());
    }
    // programs above the read limit: only the Go build information section of an ELF (`go_section`) and only for the product
    // version – their module list is not sent (unchanged behaviour for big programs)
    let full = read_file(exe);
    let go = full.as_deref().map(|d| go_packages(d, exe)).unwrap_or_default();
    let data = full.or_else(|| product_of(exe).and_then(|_| go_section(exe)));
    let Some((prod, markers)) = product_of(exe) else { return (None, go) };
    if let Some(v) = data.as_deref().filter(|_| !markers.is_empty()).and_then(|d| version_in_bytes(d, markers)) {
        return (Some((prod.into(), v, "binary".into())), go);
    }
    if let Some(v) = data.as_deref().and_then(go_info).and_then(|g| go_product_version(&g)) {
        return (Some((prod.into(), v, "buildinfo".into())), go);
    }
    (version_from_path(exe).map(|v| (prod.into(), v, "path".into())), go)
}

// --- Services recognised by their home directory (plan B9, way 2) -------------------------------------------------------
//
// Kibana and OpenSearch Dashboards run as `node`, Logstash/Solr/Elasticsearch/OpenSearch as `java`: the program file says nothing
// about the product. The command line names the home directory; the version stands in a small file there. Read only: the
// service is never asked (no HTTP request), nothing is started, no JAR is opened (only its file NAME is read).

/// Largest command line looked at (bytes)
const CMDLINE_MAX: usize = 16 << 10;
/// Services reported per run
const MAX_SERVICES: usize = 20;
/// Largest version file (bytes)
const SERVICE_FILE_MAX: u64 = 1 << 20;
/// Entries read from one directory when looking for a JAR name
const MAX_DIR_ENTRIES: usize = 200;
/// Home directories under these folders belong to the package manager (way 1 delivers them, otherwise rows would double)
const PACKAGE_HOMES: &[&str] = &["/usr/share/", "/usr/lib/", "/usr/lib64/", "/var/lib/"];

/// (product, home directory) from the command line of a `java` or `node` process, else `None`
pub fn service_of(exe: &str, args: &[String]) -> Option<(&'static str, String)> {
    let jvm = |name: &str| args.iter().find_map(|a| a.strip_prefix(&format!("-D{name}=")).map(str::to_string)).filter(|v| v.starts_with('/'));
    let exe = base(exe);
    if exe.starts_with("java") {
        if let Some(h) = jvm("solr.install.dir") {
            return Some(("solr", h));
        }
        if let Some(h) = jvm("es.path.home") {
            return Some(("elasticsearch", h));
        }
        if let Some(h) = jvm("opensearch.path.home") {
            return Some(("opensearch", h));
        }
        // Keycloak (Quarkus): `-Dkc.home.dir=/opt/keycloak/bin/..` (set by kc.sh); `..` is resolved in the text (since 0.9.17)
        if let Some(h) = jvm("kc.home.dir") {
            let h = lexical_clean(&h);
            if h.len() > 1 {
                return Some(("keycloak", h));
            }
        }
        // Logstash: `org.logstash.Logstash`, home = folder in front of `/logstash-core/` in the class path
        if args.iter().any(|a| a == "org.logstash.Logstash") {
            let h = args.iter().find_map(|a| a.split(':').find_map(|c| c.split_once("/logstash-core/").map(|(h, _)| h.to_string())))?;
            return h.starts_with('/').then_some(("logstash", h));
        }
    } else if exe == "node" || exe == "nodejs" {
        // `node …/kibana/bin/../src/cli/dist` or `node …/src/cli`; the product is confirmed by package.json (`service_version`)
        for a in args {
            let home = a.split_once("/bin/../src/cli").or_else(|| a.split_once("/src/cli")).map(|(h, _)| h);
            if let Some(h) = home.filter(|h| h.starts_with('/')) {
                return Some(("kibana", h.to_string()));
            }
        }
    }
    None
}

/// Plain file names (not paths) in `dir` – at most `MAX_DIR_ENTRIES`, no recursion
fn dir_names(dir: &str) -> Vec<String> {
    std::fs::read_dir(dir).map(|rd| rd.flatten().take(MAX_DIR_ENTRIES).map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default()
}

/// Small regular file as text (no devices/FIFOs, at most `SERVICE_FILE_MAX`)
fn small_text(p: &str) -> Option<String> {
    // regular file only (checked before opening: a FIFO or device is never opened)
    let m = std::fs::metadata(p).ok()?;
    if !m.is_file() || m.len() > SERVICE_FILE_MAX {
        return None;
    }
    let f = std::fs::File::open(p).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut s = String::new();
    f.take(SERVICE_FILE_MAX).read_to_string(&mut s).ok()?;
    Some(s)
}

/// The single `<prefix>-X.Y.Z.jar` in `dir`; several different versions → `None` (ambiguous)
fn jar_version(dir: &str, prefix: &str) -> Option<String> {
    let mut found: Vec<String> = dir_names(dir)
        .iter()
        .filter_map(|n| n.strip_prefix(prefix)?.strip_prefix('-')?.strip_suffix(".jar").map(str::to_string))
        .filter(|v| version_at(v).as_deref() == Some(v.as_str()) && v.split('.').count() == 3)
        .collect();
    found.sort();
    found.dedup();
    (found.len() == 1).then(|| found.remove(0))
}

/// Version from the folder name (`/opt/solr-9.7.0`, `/opt/logstash-8.15.0`; a symlink such as `/opt/solr` is resolved)
fn home_name_version(home: &str, product: &str) -> Option<String> {
    let real = std::fs::canonicalize(home).ok()?;
    let name = real.file_name()?.to_string_lossy().into_owned();
    let v = name.strip_prefix(product)?.trim_start_matches(['-', '_']);
    version_at(v).filter(|x| x == v)
}

/// `/opt/keycloak/bin/..` → `/opt/keycloak` (only text: no file system access, no symlinks resolved)
pub fn lexical_clean(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Keycloak version from the files of its home directory (never starts it, never opens a JAR): `version.txt`
/// (`Keycloak - Version 26.0.8`), else the file name `lib/lib/main/org.keycloak.keycloak-services-<ver>.jar`, else the folder name
fn keycloak_version(fs: &tyrosd_core::rootfs::FsRoot, home: &str) -> String {
    let from_txt = fs.read_string(&format!("{home}/version.txt"), SERVICE_FILE_MAX).and_then(|t| {
        let l = t.lines().next()?.to_string();
        let v = l.split_once("Version ")?.1.trim().to_string();
        (version_at(&v).as_deref() == Some(v.as_str())).then_some(v)
    });
    if let Some(v) = from_txt {
        return v;
    }
    let dir = format!("{home}/lib/lib/main");
    let mut found: Vec<String> = fs
        .read_dir(&dir, MAX_DIR_ENTRIES)
        .into_iter()
        .filter_map(|(n, _)| n.strip_prefix("org.keycloak.keycloak-services-")?.strip_suffix(".jar").map(str::to_string))
        .filter(|v| version_at(v).as_deref() == Some(v.as_str()))
        .collect();
    found.sort();
    found.dedup();
    if found.len() == 1 {
        return found.remove(0);
    }
    let name = home.rsplit('/').next().unwrap_or("");
    let v = name.strip_prefix("keycloak").map(|r| r.trim_start_matches(['-', '_'])).unwrap_or("");
    if !v.is_empty() && version_at(v).as_deref() == Some(v) {
        return v.to_string();
    }
    String::new()
}

/// Product and version of a service from its home directory; the version is empty when the files do not say (the central then
/// shows “version not determinable”). Kibana is confirmed – or turned into OpenSearch Dashboards – by `package.json`.
pub fn service_version(product: &'static str, home: &str) -> Option<(&'static str, String)> {
    match product {
        "kibana" => {
            let v: serde_json::Value = serde_json::from_str(&small_text(&format!("{home}/package.json"))?).ok()?;
            let prod = match v["name"].as_str()? {
                "kibana" => "kibana",
                "opensearch-dashboards" => "opensearch-dashboards",
                _ => return None, // something else that happens to live under `src/cli`
            };
            Some((prod, v["version"].as_str().filter(|s| version_at(s).as_deref() == Some(*s)).unwrap_or("").to_string()))
        }
        "logstash" => {
            let from_yml = small_text(&format!("{home}/versions.yml")).and_then(|t| t.lines().find_map(|l| l.trim().strip_prefix("logstash:").map(|r| r.trim().trim_matches(['\'', '"']).to_string())));
            let v = from_yml.filter(|s| version_at(s).as_deref() == Some(s.as_str())).or_else(|| home_name_version(home, "logstash"));
            Some((product, v.unwrap_or_default()))
        }
        "solr" => {
            let v = jar_version(&format!("{home}/server/solr-webapp/webapp/WEB-INF/lib"), "solr-core")
                .or_else(|| jar_version(&format!("{home}/dist"), "solr-core"))
                .or_else(|| home_name_version(home, "solr"));
            Some((product, v.unwrap_or_default()))
        }
        "elasticsearch" | "opensearch" => Some((product, jar_version(&format!("{home}/lib"), product).unwrap_or_default())),
        "keycloak" => Some((product, keycloak_version(&tyrosd_core::rootfs::FsRoot::host(""), home))),
        _ => None,
    }
}

/// Services (Kibana, OpenSearch Dashboards, Logstash, Solr, Elasticsearch, OpenSearch) that were not installed by the package
/// manager: entries `Binary <product> <version> service <home>`; the version is empty when the files do not say.
/// Processes in another mount namespace (containers) are skipped.
pub fn service_homes() -> Vec<Package> {
    let mut out = Vec::new();
    // without the mount namespace link (very old kernels, restricted /proc) containers cannot be told apart: nothing is read
    let Ok(own_ns) = std::fs::read_link("/proc/self/ns/mnt") else { return out };
    let Ok(rd) = std::fs::read_dir("/proc") else { return out };
    let (mut looked, mut looked_foreign) = (0, 0);
    for e in rd.flatten() {
        if !e.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let pid = e.path();
        let Ok(exe) = std::fs::read_link(pid.join("exe")) else { continue };
        let exe = exe.to_string_lossy().into_owned();
        let b = base(&exe);
        if !(b.starts_with("java") || b == "node" || b == "nodejs") {
            continue;
        }
        let foreign = std::fs::read_link(pid.join("ns/mnt")).ok().as_ref() != Some(&own_ns);
        // container: its files are only read for Keycloak and only through the container root (`openat2`, no symlink escape)
        if foreign {
            looked_foreign += 1;
            if looked_foreign > 30 {
                continue;
            }
        } else {
            looked += 1;
            if looked > MAX_SERVICES * 5 {
                break;
            }
        }
        let Ok(f) = std::fs::File::open(pid.join("cmdline")) else { continue };
        let mut raw = Vec::new();
        if f.take(CMDLINE_MAX as u64).read_to_end(&mut raw).is_err() {
            continue;
        }
        let args: Vec<String> = raw.split(|b| *b == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()).collect();
        let Some((prod, home)) = service_of(&exe, &args) else { continue };
        if foreign {
            if prod == "keycloak" {
                if let Ok(fs) = tyrosd_core::rootfs::FsRoot::contained(&format!("{}/root", pid.display())) {
                    out.push(Package { ecosystem: ECOSYSTEM.into(), name: "keycloak".into(), version: keycloak_version(&fs, &home), source: "service".into(), location: home, installed: None });
                }
            }
            continue;
        }
        if PACKAGE_HOMES.iter().any(|p| home.starts_with(p)) || home.contains("..") {
            continue;
        }
        if let Some((product, version)) = service_version(prod, &home) {
            out.push(Package { ecosystem: ECOSYSTEM.into(), name: product.into(), version, source: "service".into(), location: home, installed: None });
        }
        if out.len() >= MAX_SERVICES {
            break;
        }
    }
    out
}

/// Running programs without a package, with product and version
pub fn collect() -> Vec<Package> {
    let mut exes: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            if !e.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(exe) = std::fs::read_link(e.path().join("exe")) else { continue };
            let exe = exe.to_string_lossy().into_owned();
            if exe.ends_with(" (deleted)") || exe.starts_with("/opt/tyrosecd/") || exe.starts_with("/proc/") || exe.starts_with("/memfd:") {
                continue;
            }
            if seen.insert(exe.clone()) {
                exes.push(exe);
            }
        }
    }
    let rpm = std::path::Path::new("/var/lib/rpm").is_dir() || std::path::Path::new("/usr/lib/sysimage/rpm").is_dir();
    let owned = packaged_files();
    let mut out = Vec::new();
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let cache = cache.get_or_insert_with(HashMap::new);
    for exe in exes {
        // programs of the package manager are covered by the distribution's advisories
        if owned.contains(&exe) || (owned.is_empty() && rpm && system_path(&exe)) {
            continue;
        }
        let Ok(m) = std::fs::metadata(&exe) else { continue };
        let key = (exe.clone(), m.size(), m.mtime());
        let (hit, go) = cache.entry(key).or_insert_with(|| identify(&exe)).clone();
        if let Some((p, v, how)) = hit {
            out.push(Package { ecosystem: ECOSYSTEM.into(), name: p, version: v, source: how, location: exe.clone(), installed: None });
        }
        out.extend(go);
        if out.len() >= MAX_ENTRIES * 20 {
            break;
        }
    }
    if cache.len() > 2000 {
        cache.clear();
    }
    out.extend(service_homes());
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    fn put(root: &std::path::Path, rel: &str, body: &str) {
        let f = root.join(rel);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, body).unwrap();
    }

    /// Plan B9, way 2: product and home directory from the command line
    #[test]
    fn services_from_command_lines() {
        let j = "/usr/lib/jvm/java-17/bin/java";
        assert_eq!(service_of(j, &args(&["java", "-Xmx512m", "-Dsolr.install.dir=/opt/solr", "-jar", "start.jar"])), Some(("solr", "/opt/solr".into())));
        assert_eq!(service_of(j, &args(&["java", "-Des.path.home=/opt/elasticsearch-8.15.0", "-Des.path.conf=/etc/elasticsearch"])), Some(("elasticsearch", "/opt/elasticsearch-8.15.0".into())));
        assert_eq!(service_of(j, &args(&["java", "-Dopensearch.path.home=/opt/opensearch-2.17.0"])), Some(("opensearch", "/opt/opensearch-2.17.0".into())));
        assert_eq!(service_of(j, &args(&["java", "-cp", "/opt/logstash-8.15.0/logstash-core/lib/jars/a.jar:/x/b.jar", "org.logstash.Logstash"])), Some(("logstash", "/opt/logstash-8.15.0".into())));
        assert_eq!(service_of("/opt/kibana-8.15.0/node/bin/node", &args(&["node", "/opt/kibana-8.15.0/bin/../src/cli/dist"])), Some(("kibana", "/opt/kibana-8.15.0".into())));
        assert_eq!(service_of("/usr/bin/node", &args(&["node", "/srv/osd/src/cli"])), Some(("kibana", "/srv/osd".into())), "name decided by package.json");
        // negatives: other Java programs, relative paths, other interpreters
        assert_eq!(service_of(j, &args(&["java", "-jar", "app.jar"])), None);
        assert_eq!(service_of(j, &args(&["java", "-Dsolr.install.dir=relative/solr"])), None);
        assert_eq!(service_of(j, &args(&["java", "org.logstash.Logstash"])), None, "no class path → no home");
        assert_eq!(service_of("/usr/bin/python3", &args(&["python3", "-Dsolr.install.dir=/opt/solr"])), None);
        assert_eq!(service_of("/usr/bin/node", &args(&["node", "server.js"])), None);
    }

    #[test]
    fn service_versions_from_small_files() {
        let d = std::env::temp_dir().join(format!("tyrosd-svc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let h = |rel: &str| d.join(rel).to_string_lossy().into_owned();
        // Kibana / OpenSearch Dashboards: package.json
        put(&d, "kibana-8.15.0/package.json", r#"{"name":"kibana","version":"8.15.0"}"#);
        assert_eq!(service_version("kibana", &h("kibana-8.15.0")), Some(("kibana", "8.15.0".to_string())));
        put(&d, "osd/package.json", r#"{"name":"opensearch-dashboards","version":"2.17.0"}"#);
        assert_eq!(service_version("kibana", &h("osd")), Some(("opensearch-dashboards", "2.17.0".to_string())));
        put(&d, "other/package.json", r#"{"name":"other","version":"1.2.3"}"#);
        assert_eq!(service_version("kibana", &h("other")), None, "foreign package.json: no entry");
        assert_eq!(service_version("kibana", &h("missing")), None, "file missing: no entry, no error");
        put(&d, "weird/package.json", r#"{"name":"kibana","version":"8.x-dev"}"#);
        assert_eq!(service_version("kibana", &h("weird")), Some(("kibana", String::new())), "unusable version: entry without version");
        put(&d, "broken/package.json", "{");
        assert_eq!(service_version("kibana", &h("broken")), None);
        // Logstash: versions.yml, else the folder name
        put(&d, "logstash-8.15.0/versions.yml", "---\nlogstash: 8.15.0\nlogstash-core: 8.15.0\n");
        assert_eq!(service_version("logstash", &h("logstash-8.15.0")), Some(("logstash", "8.15.0".to_string())));
        std::fs::create_dir_all(d.join("logstash-7.17.9")).unwrap();
        assert_eq!(service_version("logstash", &h("logstash-7.17.9")), Some(("logstash", "7.17.9".to_string())), "folder name");
        std::fs::create_dir_all(d.join("lsx")).unwrap();
        assert_eq!(service_version("logstash", &h("lsx")), Some(("logstash", String::new())), "nothing says the version → empty");
        // Solr: JAR name; symlink /opt/solr → /opt/solr-8.11.2 without a JAR → folder name
        put(&d, "solr-9.7.0/server/solr-webapp/webapp/WEB-INF/lib/solr-core-9.7.0.jar", "");
        put(&d, "solr-9.7.0/server/solr-webapp/webapp/WEB-INF/lib/solr-solrj-9.7.0.jar", "");
        assert_eq!(service_version("solr", &h("solr-9.7.0")), Some(("solr", "9.7.0".to_string())));
        std::fs::create_dir_all(d.join("solr-8.11.2")).unwrap();
        std::os::unix::fs::symlink(d.join("solr-8.11.2"), d.join("solr")).unwrap();
        assert_eq!(service_version("solr", &h("solr")), Some(("solr", "8.11.2".to_string())));
        // two different solr-core versions: ambiguous → empty
        put(&d, "solr2/server/solr-webapp/webapp/WEB-INF/lib/solr-core-9.7.0.jar", "");
        put(&d, "solr2/server/solr-webapp/webapp/WEB-INF/lib/solr-core-8.11.0.jar", "");
        assert_eq!(service_version("solr", &h("solr2")), Some(("solr", String::new())));
        // Elasticsearch / OpenSearch: lib/<product>-X.jar (the -core/-cli JARs have other names)
        put(&d, "es/lib/elasticsearch-8.15.0.jar", "");
        put(&d, "es/lib/elasticsearch-core-8.15.0.jar", "");
        assert_eq!(service_version("elasticsearch", &h("es")), Some(("elasticsearch", "8.15.0".to_string())));
        put(&d, "os/lib/opensearch-2.17.0.jar", "");
        assert_eq!(service_version("opensearch", &h("os")), Some(("opensearch", "2.17.0".to_string())));
        // directory instead of a file, oversized file: skipped
        std::fs::create_dir_all(d.join("dirk/package.json")).unwrap();
        assert_eq!(service_version("kibana", &h("dirk")), None);
        put(&d, "big/package.json", &format!("{{\"name\":\"kibana\",\"version\":\"8.0.0\"}}{}", " ".repeat(2 << 20)));
        assert_eq!(service_version("kibana", &h("big")), None);
        let _ = std::fs::remove_dir_all(d);
    }

    /// Real process: a copy of `sh` called `java` with the Solr flag in its command line is found through /proc
    #[test]
    fn service_homes_finds_a_running_process_and_ignores_package_homes() {
        let d = std::env::temp_dir().join(format!("tyrosd-svcproc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        put(&d, "solr-9.7.0/server/solr-webapp/webapp/WEB-INF/lib/solr-core-9.7.0.jar", "");
        let java = d.join("java");
        if std::fs::copy("/bin/sh", &java).is_err() {
            return; // no /bin/sh to copy (exotic build container): nothing to test
        }
        let home = d.join("solr-9.7.0").to_string_lossy().into_owned();
        // a parallel test may fork while the copy is still open for writing in this process: the exec then fails with ETXTBSY (os error 26); try again
        let mut child = {
            let mut tries = 0;
            loop {
                match std::process::Command::new(&java).args(["-c", "sleep 5", &format!("-Dsolr.install.dir={home}")]).spawn() {
                    Ok(c) => break c,
                    Err(e) if e.raw_os_error() == Some(26) && tries < 40 => {
                        tries += 1;
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    Err(e) => panic!("spawn: {e}"),
                }
            }
        };
        std::thread::sleep(std::time::Duration::from_millis(300));
        let found = service_homes();
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&d);
        let hit = found.iter().find(|p| p.location == home).unwrap_or_else(|| panic!("not found: {found:?}"));
        assert_eq!((hit.ecosystem.as_str(), hit.name.as_str(), hit.version.as_str(), hit.source.as_str()), ("Binary", "solr", "9.7.0", "service"));
        // a home under /usr/share (package) is never reported
        assert!(PACKAGE_HOMES.iter().any(|p| "/usr/share/kibana".starts_with(p)));
    }

    /// Plan B10 (b): Keycloak from `-Dkc.home.dir` (real command line of Keycloak 26.0.8 recorded in the lab), version from files only
    #[test]
    fn keycloak_home_and_version() {
        let j = "/usr/lib/jvm/java-21-openjdk/bin/java";
        let a = args(&["java", "-Dkc.config.built=true", "-Xms64m", "-Dkc.home.dir=/opt/keycloak/bin/..", "-Djboss.server.config.dir=/opt/keycloak/bin/../conf", "-cp", "/opt/keycloak/bin/../lib/quarkus-run.jar", "io.quarkus.bootstrap.runner.QuarkusEntryPoint", "--profile=dev", "start-dev"]);
        assert_eq!(service_of(j, &a), Some(("keycloak", "/opt/keycloak".into())));
        assert_eq!(service_of(j, &args(&["java", "-Dkc.home.dir=relative/kc"])), None);
        assert_eq!(service_of(j, &args(&["java", "-Dkc.home.dir=/.."])), None, "root is no home");
        assert_eq!(service_of("/usr/bin/python3", &args(&["python3", "-Dkc.home.dir=/opt/keycloak"])), None);
        assert_eq!(lexical_clean("/opt/keycloak/bin/.."), "/opt/keycloak");
        assert_eq!(lexical_clean("/opt//keycloak-24.0.2/./x/../"), "/opt/keycloak-24.0.2");
        assert_eq!(lexical_clean("/a/../../.."), "/");
        let d = std::env::temp_dir().join(format!("tyrosd-kc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let h = |rel: &str| d.join(rel).to_string_lossy().into_owned();
        // version.txt (real content: "Keycloak - Version 26.0.8")
        put(&d, "kc1/version.txt", "Keycloak - Version 26.0.8\n");
        assert_eq!(service_version("keycloak", &h("kc1")), Some(("keycloak", "26.0.8".to_string())));
        // JAR file name (real: lib/lib/main/org.keycloak.keycloak-services-26.0.8.jar), a different jar name is ignored
        put(&d, "kc2/lib/lib/main/org.keycloak.keycloak-services-24.0.5.jar", "");
        put(&d, "kc2/lib/lib/main/org.keycloak.keycloak-core-24.0.5.jar", "");
        assert_eq!(service_version("keycloak", &h("kc2")), Some(("keycloak", "24.0.5".to_string())));
        // folder name
        std::fs::create_dir_all(d.join("keycloak-23.0.7")).unwrap();
        assert_eq!(service_version("keycloak", &h("keycloak-23.0.7")), Some(("keycloak", "23.0.7".to_string())));
        // two different services JARs: ambiguous, folder name unusable → entry without a version (not guessed)
        put(&d, "kc3/lib/lib/main/org.keycloak.keycloak-services-24.0.5.jar", "");
        put(&d, "kc3/lib/lib/main/org.keycloak.keycloak-services-25.0.1.jar", "");
        assert_eq!(service_version("keycloak", &h("kc3")), Some(("keycloak", String::new())));
        // nothing readable, junk version.txt: empty version, never a panic
        std::fs::create_dir_all(d.join("kc4")).unwrap();
        assert_eq!(service_version("keycloak", &h("kc4")), Some(("keycloak", String::new())));
        put(&d, "kc5/version.txt", "Keycloak - Version latest\n");
        assert_eq!(service_version("keycloak", &h("kc5")), Some(("keycloak", String::new())));
        put(&d, "kc6/version.txt", "\u{0}\u{ff}");
        assert_eq!(service_version("keycloak", &h("kc6")), Some(("keycloak", String::new())));
        // Vault as a program name (version from the Go build information or the install path)
        assert_eq!(product_of("/usr/bin/vault").unwrap().0, "vault");
        assert_eq!(version_from_path("/opt/vault/1.15.4/vault").as_deref(), Some("1.15.4"));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn products_and_paths() {
        assert_eq!(product_of("/users/apache2.4.41/bin/httpd").unwrap().0, "apache-httpd");
        assert_eq!(product_of("/opt/php-8.4.27/sbin/php-fpm").unwrap().0, "php");
        assert_eq!(product_of("/usr/sbin/php-fpm8.3").unwrap().0, "php");
        assert_eq!(product_of("/root/.nvm/versions/node/v20.19.5/bin/node").unwrap().0, "nodejs");
        assert!(product_of("/opt/vendor/bin/some-daemon").is_none());
        assert_eq!(version_from_path("/users/apache2.4.41/bin/httpd").as_deref(), Some("2.4.41"));
        assert_eq!(version_from_path("/opt/php-8.4.27/sbin/php-fpm").as_deref(), Some("8.4.27"));
        assert_eq!(version_from_path("/root/.nvm/versions/node/v20.19.5/bin/node").as_deref(), Some("20.19.5"));
        assert_eq!(version_from_path("/users/mysql8.0.18/bin/mysqld").as_deref(), Some("8.0.18"));
        assert_eq!(version_from_path("/opt/php84/sbin/php-fpm"), None, "major only is not enough");
        assert_eq!(version_from_path("/opt/vendor/node-v22/bin/node"), None);
    }

    #[test]
    fn version_strings_in_binaries() {
        let bin = b"\x00\x01Server: Apache/2.4.41 (Unix)\x00X-Powered-By: PHP/8.4.27\x00https://nodejs.org/download/release/v20.19.5/node-v20.19.5.tar.gz\x00";
        assert_eq!(version_in_bytes(bin, &["Apache/"]).as_deref(), Some("2.4.41"));
        assert_eq!(version_in_bytes(bin, &["X-Powered-By: PHP/"]).as_deref(), Some("8.4.27"));
        assert_eq!(version_in_bytes(bin, &["nodejs.org/download/release/v"]).as_deref(), Some("20.19.5"));
        // marker without a full version first, real one later
        assert_eq!(version_in_bytes(b"nginx/%s\x00nginx/1.25.3\x00", &["nginx/"]).as_deref(), Some("1.25.3"));
        assert_eq!(version_in_bytes(b"nginx/\x00", &["nginx/"]), None);
    }

    #[test]
    fn go_build_info() {
        // header: magic (14) + ptr size + flags (2 = inline strings), padded to 32, then varint strings
        let mut b = vec![0u8; 7];
        let mut h = b"\xff Go buildinf:".to_vec();
        h.push(8);
        h.push(2);
        h.resize(32, 0);
        let ver = b"go1.21.5";
        let sentinel = [0x30u8; 16];
        let text = "path\tgithub.com/acme/tool\nmod\tgithub.com/acme/tool\t(devel)\t\ndep\tgolang.org/x/net\tv0.17.0\th1:x=\ndep\tgithub.com/old/lib\tv1.0.0\th1:y=\n=>\tgithub.com/new/lib\tv1.2.3\th1:z=\nbuild\t-compiler=gc\n";
        let mut mi = sentinel.to_vec();
        mi.extend_from_slice(text.as_bytes());
        mi.extend_from_slice(&sentinel);
        h.push(ver.len() as u8);
        h.extend_from_slice(ver);
        h.push((mi.len() & 0x7f) as u8 | 0x80);
        h.push((mi.len() >> 7) as u8);
        h.extend_from_slice(&mi);
        b.extend_from_slice(&h);
        let p = go_packages(&b, "/opt/tool");
        let got: Vec<_> = p.iter().map(|x| (x.name.as_str(), x.version.as_str())).collect();
        assert_eq!(got, vec![("stdlib", "1.21.5"), ("golang.org/x/net", "0.17.0"), ("github.com/new/lib", "1.2.3")]);
        assert!(go_packages(b"no go here", "/x").is_empty());
    }

    fn go_binary(mod_line: &str, build: &str) -> Vec<u8> {
        let mut b = vec![0u8; 7];
        let mut h = b"\xff Go buildinf:".to_vec();
        h.push(8);
        h.push(2);
        h.resize(32, 0);
        let ver = b"go1.22.3";
        let sentinel = [0x30u8; 16];
        let text = format!("path\tgithub.com/acme/prog/cmd\n{mod_line}\ndep\tgolang.org/x/net\tv0.17.0\th1:x=\n{build}\n");
        let mut mi = sentinel.to_vec();
        mi.extend_from_slice(text.as_bytes());
        mi.extend_from_slice(&sentinel);
        h.push(ver.len() as u8);
        h.extend_from_slice(ver);
        h.push((mi.len() & 0x7f) as u8 | 0x80);
        h.push((mi.len() >> 7) as u8);
        h.extend_from_slice(&mi);
        b.extend_from_slice(&h);
        b
    }

    /// Minimal ELF64 with the sections (null, .go.buildinfo, .shstrtab)
    fn fake_elf(bi: &[u8]) -> Vec<u8> {
        let strtab = b"\0.go.buildinfo\0.shstrtab\0";
        let mut v = vec![0u8; 64];
        v[..4].copy_from_slice(b"\x7fELF");
        v[4] = 2;
        v[5] = 1;
        let off_bi = v.len() as u64;
        v.extend_from_slice(bi);
        let off_str = v.len() as u64;
        v.extend_from_slice(strtab);
        let shoff = v.len() as u64;
        let sh = |name: u32, off: u64, size: u64| {
            let mut s = vec![0u8; 64];
            s[0..4].copy_from_slice(&name.to_le_bytes());
            s[0x18..0x20].copy_from_slice(&off.to_le_bytes());
            s[0x20..0x28].copy_from_slice(&size.to_le_bytes());
            s
        };
        v.extend(vec![0u8; 64]);
        v.extend(sh(1, off_bi, bi.len() as u64));
        v.extend(sh(15, off_str, strtab.len() as u64));
        v[0x28..0x30].copy_from_slice(&shoff.to_le_bytes());
        v[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes());
        v[0x3C..0x3E].copy_from_slice(&3u16.to_le_bytes());
        v[0x3E..0x40].copy_from_slice(&2u16.to_le_bytes());
        v
    }

    /// Plan B10 (c): a Go program above the read limit (Vault) – only the build information section is read
    #[test]
    fn go_section_of_a_big_elf() {
        let d = std::env::temp_dir().join(format!("tyrosd-elf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let bi = go_binary("mod\tgithub.com/hashicorp/vault\tv1.15.4\t", "build\t-compiler=gc");
        // the section holds the header at its start (the helper has 7 filler bytes in front: strip them)
        let elf = fake_elf(&bi[7..]);
        let p = d.join("vault");
        std::fs::write(&p, &elf).unwrap();
        let w = go_section(p.to_str().unwrap()).expect("section");
        assert_eq!(go_product_version(&go_info(&w).unwrap()).as_deref(), Some("1.15.4"));
        // not an ELF, a text file, a directory, truncated section table: nothing, no panic
        std::fs::write(d.join("txt"), "hello").unwrap();
        assert!(go_section(d.join("txt").to_str().unwrap()).is_none());
        assert!(go_section(d.to_str().unwrap()).is_none());
        std::fs::write(d.join("cut"), &elf[..elf.len() - 40]).unwrap();
        assert!(go_section(d.join("cut").to_str().unwrap()).is_none());
        let mut bad = elf.clone();
        bad[0x3C..0x3E].copy_from_slice(&60000u16.to_le_bytes());
        std::fs::write(d.join("bad"), &bad).unwrap();
        assert!(go_section(d.join("bad").to_str().unwrap()).is_none());
        assert!(go_section("/does/not/exist").is_none());
        // the ELF without the section (only null + strtab names changed): nothing
        let mut other = elf.clone();
        let pos = other.windows(13).position(|w| w == b".go.buildinfo").unwrap() + 4; // inside the string table text
        other[pos] = b'X';
        std::fs::write(d.join("other"), &other).unwrap();
        assert!(go_section(d.join("other").to_str().unwrap()).is_none());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn go_version_from_main_module_or_ldflags() {
        // release tag in the main module
        let g = go_info(&go_binary("mod\tgithub.com/grafana/loki/v3\tv3.1.1\t", "build\t-compiler=gc")).unwrap();
        assert_eq!(go_product_version(&g).as_deref(), Some("3.1.1"));
        assert_eq!(g.main.as_ref().unwrap().0, "github.com/grafana/loki/v3");
        // (devel): only the linker flags carry the version (Prometheus family)
        let g = go_info(&go_binary("mod\tgithub.com/prometheus/node_exporter\t(devel)\t", "build\t-ldflags=\"-X github.com/prometheus/common/version.Version=1.8.2 -X github.com/prometheus/common/version.Revision=abc\"")).unwrap();
        assert_eq!(g.xflags[0], ("github.com/prometheus/common/version.Version".to_string(), "1.8.2".to_string()));
        assert_eq!(go_product_version(&g).as_deref(), Some("1.8.2"));
        // pseudo-version and no flags: unknown → caller uses the install path
        let g = go_info(&go_binary("mod\tgithub.com/acme/prog\tv0.0.0-20240101123456-abcdef123456\t", "build\t-compiler=gc")).unwrap();
        assert_eq!(go_product_version(&g), None);
        let g = go_info(&go_binary("mod\tgithub.com/acme/prog\t(devel)\t", "build\t-compiler=gc")).unwrap();
        assert_eq!(go_product_version(&g), None);
        // `-X main.version=v27.3.1` (separate tokens, v prefix)
        let g = go_info(&go_binary("mod\tgithub.com/docker/docker\t(devel)\t", "build\t-ldflags=-s -w -X main.version=v27.3.1")).unwrap();
        assert_eq!(go_product_version(&g).as_deref(), Some("27.3.1"));
        // the main module is reported as a Go package only with a release version
        let p = go_packages(&go_binary("mod\tgithub.com/grafana/loki/v3\tv3.1.1\t", "build\t-compiler=gc"), "/opt/loki");
        assert!(p.iter().any(|x| x.name == "github.com/grafana/loki/v3" && x.version == "3.1.1"));
        let p = go_packages(&go_binary("mod\tgithub.com/acme/prog\t(devel)\t", "build\t-compiler=gc"), "/opt/x");
        assert!(!p.iter().any(|x| x.name == "github.com/acme/prog"));
    }

    #[test]
    fn ldflags_parser() {
        assert_eq!(parse_ldflags("-s -w"), vec![]);
        assert_eq!(parse_ldflags("-X a.b=1 -X c.d=2"), vec![("a.b".to_string(), "1".to_string()), ("c.d".to_string(), "2".to_string())]);
        assert_eq!(parse_ldflags("\"-X a.b=1.2.3\""), vec![("a.b".to_string(), "1.2.3".to_string())]);
    }

    #[test]
    fn new_go_products_are_known() {
        for (exe, prod) in [("/opt/loki/loki-linux-amd64", "loki"), ("/usr/local/bin/promtail", "loki"), ("/opt/tempo/tempo", "tempo"), ("/usr/local/bin/alloy", "alloy"),
            ("/opt/mattermost/bin/mattermost", "mattermost"), ("/usr/local/bin/node_exporter", "node_exporter"), ("/opt/jaeger/jaeger-all-in-one", "jaeger"),
            ("/usr/local/bin/dockerd", "docker-engine"), ("/usr/local/bin/containerd", "containerd"), ("/root/.pyenv/versions/3.11.4/bin/python3", "python")] {
            let name = exe.rsplit('/').next().unwrap();
            // names with a platform suffix are not matched (only exact program names)
            if name == "loki-linux-amd64" {
                assert!(product_of(exe).is_none());
                continue;
            }
            assert_eq!(product_of(exe).map(|x| x.0), Some(prod), "{exe}");
        }
        assert_eq!(version_from_path("/root/.pyenv/versions/3.11.4/bin/python3").as_deref(), Some("3.11.4"));
        assert!(product_of("/usr/local/bin/containerd-shim-runc-v2").is_none());
    }

    #[test]
    fn collect_runs() {
        // test environment: own test binary is not a known product → nothing, no panic
        let v = collect();
        assert!(v.iter().all(|p| p.ecosystem == ECOSYSTEM && !p.version.is_empty()));
    }
}
