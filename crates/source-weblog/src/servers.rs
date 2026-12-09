//! Web servers outside the standard paths (0.9.14): running web server processes, the access logs they hold open and
//! their configuration. A self-compiled Apache or nginx (own prefix under /opt, /usr/local or any other folder) logs to
//! files the standard locations never cover – without this the agent read none of its access logs and nobody noticed.
//!
//! Read only and bounded: `/proc/<pid>/{comm,stat,exe,cmdline,fd}` of at most `MAX_SERVERS` server processes and a few
//! workers each, at most `MAX_CONF_FILES` configuration files. The server program is never executed (no `httpd -V`,
//! no `nginx -T`).
use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// At most this many server main processes are looked at
const MAX_SERVERS: usize = 16;
/// Workers per server whose open files are read as well (they inherit the log files of the main process)
const MAX_WORKERS: usize = 2;
/// Open file descriptors read per process
const MAX_FDS: usize = 4096;
/// Configuration files read per discovery (Include chains)
const MAX_CONF_FILES: usize = 200;
/// Configuration files larger than this are skipped
const MAX_CONF_BYTES: u64 = 1 << 20;
/// Processes scanned in /proc
const MAX_PIDS: usize = 100_000;

/// A running web server (main process) with what the agent found for it
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Server {
    /// apache | nginx | lighttpd | caddy | litespeed | h2o
    pub name: String,
    /// program path from /proc/<pid>/exe
    pub exe: String,
    pub pid: i32,
    /// main configuration file (command line or derived from the program path), empty = not found
    pub conf: String,
    /// access log files of this server (held open by it or named in its configuration)
    pub logs: Vec<String>,
    /// the configuration hands access logs to a program (`CustomLog "|…"`) – those are no files the agent can read
    pub piped: bool,
    /// installed outside the system program folders or started with its own configuration: its configuration also
    /// gives webroots and domains (standard installations are covered by the standard configuration paths)
    pub custom: bool,
}

/// Result of a discovery: servers and the (webroot, domains) pairs from the configuration of `custom` servers
#[derive(Clone, Debug, Default)]
pub struct Found {
    pub servers: Vec<Server>,
    pub sites: Vec<(String, String)>,
}

/// Kind of web server for a process or program name
pub fn kind(name: &str) -> Option<&'static str> {
    Some(match name {
        "apache2" | "httpd" => "apache",
        // openSUSE: httpd-prefork, httpd-worker, older httpd2-prefork
        n if n.starts_with("httpd-") || n.starts_with("httpd2") => "apache",
        "nginx" | "openresty" => "nginx",
        "lighttpd" => "lighttpd",
        "caddy" => "caddy",
        "litespeed" | "lshttpd" | "openlitespeed" => "litespeed",
        "h2o" => "h2o",
        _ => return None,
    })
}

/// Log helper programs a server pipes its access log into (`CustomLog "|rotatelogs …"`) – their open files are the logs
fn log_helper(name: &str) -> bool {
    matches!(name, "rotatelogs" | "cronolog")
}

/// File name of an open file that looks like an access log (error, audit, debug and module logs do not count)
pub fn access_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    if n.contains("error") {
        return false;
    }
    if n.contains("access") {
        return true;
    }
    const OTHER: &[&str] = &["audit", "debug", "suexec", "rewrite", "modsec", "mod_jk", "ssl_request", "ssl_engine", "script", "pid", "lock", "mutex"];
    (n.ends_with("_log") || n.ends_with(".log")) && !OTHER.iter().any(|x| n.contains(x))
}

/// Program folders of the distribution – a server there with no own configuration on the command line is a standard
/// installation
const SYSTEM_BIN: &[&str] = &["/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/"];

fn base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// pid, parent pid and name of a process from `<proc>/<pid>/stat` (the name may contain blanks and brackets)
fn stat(proc_root: &str, pid: i32) -> Option<(i32, String)> {
    let s = std::fs::read_to_string(format!("{proc_root}/{pid}/stat")).ok()?;
    let (l, r) = (s.find('(')?, s.rfind(')')?);
    let ppid = s.get(r + 2..)?.split_whitespace().nth(1)?.parse().ok()?;
    Some((ppid, s[l + 1..r].to_string()))
}

/// Real user id of a process (`Uid:` in `<proc>/<pid>/status`)
fn uid_of(proc_root: &str, pid: i32) -> Option<u32> {
    let s = std::fs::read_to_string(format!("{proc_root}/{pid}/status")).ok()?;
    s.lines().find_map(|l| l.strip_prefix("Uid:")).and_then(|v| v.split_whitespace().next()).and_then(|v| v.parse().ok())
}

/// The process sees the same root directory as the agent (not in a container or chroot): its open paths and its
/// configuration paths mean the same files here
fn same_root(proc_root: &str, pid: i32) -> bool {
    match (std::fs::metadata(format!("{proc_root}/{pid}/root")), std::fs::metadata("/")) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

fn exe_of(proc_root: &str, pid: i32) -> String {
    std::fs::read_link(format!("{proc_root}/{pid}/exe")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Command line words; nginx rewrites its title ("nginx: master process /opt/nginx/sbin/nginx -c …"), so the words
/// are split at NUL and at blanks
fn args_of(proc_root: &str, pid: i32) -> Vec<String> {
    let b = std::fs::read(format!("{proc_root}/{pid}/cmdline")).unwrap_or_default();
    String::from_utf8_lossy(&b[..b.len().min(8192)]).split(['\0', ' ', '\t']).filter(|s| !s.is_empty()).map(str::to_string).take(64).collect()
}

/// Access log files a process holds open: regular files only (no pipes, sockets, deleted files, device files), and
/// only when the path still names the same file (dev + inode) – a server in a container sees other paths.
/// `root_only`: only files owned by root that nobody else can write (workers run as the web user and may run code
/// of the website – PHP in an Apache prefork worker could hold a file of its choice open and feed forged lines)
fn open_logs(proc_root: &str, pid: i32, helper: bool, root_only: bool, out: &mut Vec<String>) {
    let dir = format!("{proc_root}/{pid}/fd");
    let Ok(rd) = std::fs::read_dir(&dir) else { return };
    for e in rd.flatten().take(MAX_FDS) {
        let Ok(t) = std::fs::read_link(e.path()) else { continue };
        let t = t.to_string_lossy().into_owned();
        if !t.starts_with('/') || t.ends_with(" (deleted)") || ["/dev/", "/proc/", "/sys/", "/run/", "/memfd:"].iter().any(|p| t.starts_with(p)) {
            continue;
        }
        let name = base(&t);
        // log helpers name their files by date (access_log.20261208); error logs never count
        let ok = if helper { !name.to_ascii_lowercase().contains("error") } else { access_name(name) };
        if !ok || out.contains(&t) {
            continue;
        }
        let (Ok(a), Ok(b)) = (std::fs::metadata(e.path()), std::fs::metadata(&t)) else { continue };
        if root_only && (b.uid() != 0 || b.mode() & 0o022 != 0) {
            continue;
        }
        if a.is_file() && b.is_file() && a.dev() == b.dev() && a.ino() == b.ino() {
            out.push(t);
        }
    }
}

fn arg(args: &[String], flag: &str) -> Option<String> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).filter(|v| !v.starts_with('-')).cloned()
}

fn join(root: &str, p: &str) -> String {
    if p.starts_with('/') || root.is_empty() {
        p.to_string()
    } else {
        format!("{}/{p}", root.trim_end_matches('/'))
    }
}

/// `<prefix>/bin/httpd` → `<prefix>`
fn prefix_of(exe: &str) -> Option<String> {
    let dir = Path::new(exe).parent()?;
    let n = dir.file_name()?.to_string_lossy();
    (n == "bin" || n == "sbin").then(|| dir.parent()).flatten().map(|p| p.to_string_lossy().into_owned()).filter(|p| !p.is_empty() && p != "/")
}

fn first_file(c: &[&str]) -> Option<String> {
    c.iter().find(|p| Path::new(p).is_file()).map(|p| p.to_string())
}

/// Main configuration and server root (Apache ServerRoot, nginx prefix) of a server process, never by running it
fn locate(kind: &str, exe: &str, args: &[String], custom: bool) -> Option<(String, String)> {
    let prefix = if custom { prefix_of(exe) } else { None };
    match kind {
        "apache" => {
            let root = arg(args, "-d").or(prefix);
            let conf = match arg(args, "-f") {
                Some(f) => join(root.as_deref().unwrap_or(""), &f),
                None => match &root {
                    Some(r) => first_file(&[&format!("{r}/conf/httpd.conf"), &format!("{r}/conf/apache2.conf"), &format!("{r}/httpd.conf")])?,
                    None => first_file(&["/etc/apache2/apache2.conf", "/etc/apache2/httpd.conf", "/etc/httpd/conf/httpd.conf"])?,
                },
            };
            // ServerRoot: -d, the prefix, otherwise the folder above conf/ (RHEL /etc/httpd) or the config folder
            let root = root.unwrap_or_else(|| {
                let d = Path::new(&conf).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
                if d.ends_with("/conf") { d[..d.len() - 5].to_string() } else { d }
            });
            Some((conf, root))
        }
        "nginx" => {
            let root = arg(args, "-p").map(|p| p.trim_end_matches('/').to_string()).or(prefix);
            let conf = match arg(args, "-c") {
                Some(c) => join(root.as_deref().unwrap_or(""), &c),
                None => match &root {
                    Some(r) => first_file(&[&format!("{r}/conf/nginx.conf"), &format!("{r}/nginx.conf")])?,
                    None => first_file(&["/etc/nginx/nginx.conf"])?,
                },
            };
            // relative paths in nginx are relative to the prefix; without one to the configuration folder
            let root = root.unwrap_or_else(|| Path::new(&conf).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default());
            Some((conf, root))
        }
        "lighttpd" => {
            let conf = arg(args, "-f").or_else(|| first_file(&["/etc/lighttpd/lighttpd.conf"]))?;
            let root = Path::new(&conf).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
            Some((conf, root))
        }
        _ => None,
    }
}

/// Simple glob for `Include`/`include`: `*` and `?` in any path segment, a folder means all files in it (sorted)
fn expand(pattern: &str, limit: usize) -> Vec<PathBuf> {
    // iterative wildcard match with one backtrack point: linear-ish, no exponential recursion on patterns like `*a*a*a*b`
    fn matches(p: &[u8], s: &[u8]) -> bool {
        let (mut i, mut j, mut star, mut mark) = (0, 0, None, 0);
        while j < s.len() {
            if i < p.len() && (p[i] == b'?' || p[i] == s[j]) && p[i] != b'*' {
                i += 1;
                j += 1;
            } else if i < p.len() && p[i] == b'*' {
                star = Some(i);
                mark = j;
                i += 1;
            } else if let Some(st) = star {
                i = st + 1;
                mark += 1;
                j = mark;
            } else {
                return false;
            }
        }
        p[i..].iter().all(|c| *c == b'*')
    }
    let mut cur = vec![PathBuf::from("/")];
    for seg in pattern.split('/').filter(|s| !s.is_empty()) {
        let mut next = Vec::new();
        for d in &cur {
            if seg.contains(['*', '?']) {
                let Ok(rd) = std::fs::read_dir(d) else { continue };
                let mut names: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| !n.starts_with('.') && matches(seg.as_bytes(), n.as_bytes())).collect();
                names.sort();
                next.extend(names.into_iter().take(limit).map(|n| d.join(n)));
            } else {
                next.push(d.join(seg));
            }
        }
        cur = next;
        cur.truncate(limit);
    }
    let mut out = Vec::new();
    for p in cur {
        if p.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&p) {
                let mut v: Vec<PathBuf> = rd.flatten().take(10_000).map(|e| e.path()).filter(|x| x.is_file()).collect();
                v.sort();
                out.extend(v);
            }
        } else if p.is_file() {
            out.push(p);
        }
        if out.len() >= limit {
            break;
        }
    }
    out.truncate(limit);
    out
}

/// Read a configuration file: regular files only, opened non-blocking (a FIFO swapped in after a check must not
/// hang the agent), at most `MAX_CONF_BYTES` read even if the file grows meanwhile
fn read_small(f: &Path) -> Option<String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(f).ok()?;
    let m = file.metadata().ok()?;
    if !m.is_file() || m.len() > MAX_CONF_BYTES {
        return None;
    }
    let mut buf = Vec::new();
    file.take(MAX_CONF_BYTES).read_to_end(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

/// What the configuration says: access log files, piped logs, the text of every file read (for webroots/domains)
#[derive(Default, Debug)]
pub struct ConfInfo {
    pub logs: Vec<String>,
    pub piped: bool,
    pub texts: Vec<String>,
}

fn unquote(v: &str) -> &str {
    v.trim().trim_end_matches(';').trim().trim_matches('"').trim_matches('\'')
}

/// Read a web server configuration with its includes (at most `MAX_CONF_FILES` files, 8 levels). `root` is the
/// Apache ServerRoot or the nginx prefix that relative paths refer to.
pub fn read_conf(kind: &str, conf: &str, root: &str) -> ConfInfo {
    let mut info = ConfInfo::default();
    let mut seen = HashSet::new();
    let mut root = root.to_string();
    let conf_dir = Path::new(conf).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let mut stack: Vec<(PathBuf, usize)> = vec![(PathBuf::from(conf), 0)];
    // Include lines expanded per discovery (a file with thousands of Include lines must not cost thousands of
    // directory reads or a huge stack)
    let mut expansions = 0usize;
    while let Some((f, depth)) = stack.pop() {
        if seen.len() >= MAX_CONF_FILES || !seen.insert(f.clone()) {
            continue;
        }
        let Some(text) = read_small(&f) else { continue };
        let mut includes = Vec::new();
        for l in text.lines() {
            let l = l.trim();
            if l.starts_with('#') || l.is_empty() {
                continue;
            }
            let (d, rest) = l.split_once(char::is_whitespace).unwrap_or((l, ""));
            let d = d.to_ascii_lowercase();
            let first = rest.trim();
            // first argument (quoted or not)
            let a = if let Some(q) = first.strip_prefix('"') { q.split('"').next().unwrap_or("") } else { first.split_whitespace().next().unwrap_or("") };
            let a = unquote(a);
            match (kind, d.as_str()) {
                ("apache", "serverroot") if depth == 0 => root = a.trim_end_matches('/').to_string(),
                ("apache", "include" | "includeoptional") => includes.push(join(&root, a)),
                ("apache", "customlog" | "transferlog") => {
                    if a.starts_with('|') {
                        info.piped = true;
                    } else if !a.is_empty() && !a.contains('$') && !a.starts_with("syslog:") {
                        info.logs.push(join(&root, a));
                    }
                }
                ("nginx", "include") => includes.push(join(&conf_dir, a)),
                ("nginx", "access_log") => {
                    if a.starts_with("syslog:") || a.starts_with("memory:") {
                        info.piped = true;
                    } else if !a.is_empty() && a != "off" && !a.contains('$') {
                        info.logs.push(join(&root, a));
                    }
                }
                ("lighttpd", "include") => includes.push(join(&conf_dir, a)),
                ("lighttpd", "accesslog.filename") => {
                    let v = unquote(rest.trim_start_matches(['=', ' ', '\t']));
                    if v.starts_with('|') {
                        info.piped = true;
                    } else if v.starts_with('/') {
                        info.logs.push(v.to_string());
                    }
                }
                _ => {}
            }
        }
        info.texts.push(text);
        if depth < 8 {
            // reversed so that the files are read in their order of appearance
            for inc in includes.into_iter().rev() {
                expansions += 1;
                if expansions > 4 * MAX_CONF_FILES || stack.len() >= 4 * MAX_CONF_FILES {
                    break;
                }
                for p in expand(&inc, MAX_CONF_FILES).into_iter().rev() {
                    stack.push((p, depth + 1));
                }
            }
        }
    }
    info.logs.sort();
    info.logs.dedup();
    info
}

/// Find running web servers under `proc_root` (`/proc`; tests use a fake tree)
pub fn scan(proc_root: &str) -> Found {
    let Ok(rd) = std::fs::read_dir(proc_root) else { return Found::default() };
    // (pid, ppid, kind, root) of server processes, (pid, ppid) of log helpers run by root
    let mut procs: Vec<(i32, i32, &'static str, bool)> = Vec::new();
    let mut helpers: Vec<(i32, i32)> = Vec::new();
    let mut others = 0usize;
    for e in rd.flatten().take(MAX_PIDS) {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<i32>() else { continue };
        let Ok(comm) = std::fs::read_to_string(e.path().join("comm")) else { continue };
        let comm = comm.trim();
        let k = kind(comm);
        if k.is_none() && !log_helper(comm) {
            continue;
        }
        let Some((ppid, _)) = stat(proc_root, pid) else { continue };
        let root = uid_of(proc_root, pid) == Some(0);
        // processes of other users are capped separately: many processes named "nginx" or "rotatelogs" started by a
        // user must not push the real server (run by root) out of the lists
        match k {
            Some(k) if root && procs.len() < 8192 => procs.push((pid, ppid, k, true)),
            Some(k) if !root && others < 4096 => {
                others += 1;
                procs.push((pid, ppid, k, false));
            }
            None if root && helpers.len() < 256 => helpers.push((pid, ppid)),
            _ => {}
        }
    }
    procs.sort();
    let pids: HashMap<i32, (i32, &'static str)> = procs.iter().map(|(p, pp, k, _)| (*p, (*pp, *k))).collect();
    // main process: its parent is not a server process of the same kind
    // only main processes started by root: a process any user can start under a server name (and with a file of its
    // choice open) must not feed forged lines into the analysis – a user-run server is added by hand if wanted
    // the program must be a web server of the same kind (a SUID program started through a link named "nginx" carries
    // that name but not that program) and the process must see the same root (no container, no chroot)
    let mains: Vec<(i32, &'static str)> = procs
        .iter()
        .filter(|(p, pp, k, root)| {
            *root && pids.get(pp).is_none_or(|(_, pk)| pk != k) && kind(base(exe_of(proc_root, *p).trim_end_matches(" (deleted)"))) == Some(*k) && same_root(proc_root, *p)
        })
        .map(|(p, _, k, _)| (*p, *k))
        .take(MAX_SERVERS)
        .collect();
    let mut found = Found::default();
    let mut confs_read = HashSet::new();
    for (pid, k) in mains {
        let exe = exe_of(proc_root, pid);
        let exe_path = exe.trim_end_matches(" (deleted)").to_string();
        // busybox httpd writes no access log
        if base(&exe_path) == "busybox" {
            continue;
        }
        let args = args_of(proc_root, pid);
        let own_conf = ["-f", "-d", "-c", "-p"].iter().any(|f| arg(&args, f).is_some());
        let custom = !exe_path.is_empty() && (own_conf || !SYSTEM_BIN.iter().any(|d| exe_path.starts_with(d)));
        let mut s = Server { name: k.to_string(), exe: exe_path.clone(), pid, custom, ..Default::default() };
        // open files of the main process, a few workers and the log helpers it started
        let mut logs = Vec::new();
        open_logs(proc_root, pid, false, false, &mut logs);
        let workers: Vec<i32> = procs.iter().filter(|(_, pp, k2, _)| *pp == pid && *k2 == k).map(|(p, _, _, _)| *p).take(MAX_WORKERS).collect();
        for w in &workers {
            open_logs(proc_root, *w, false, true, &mut logs);
        }
        // piped loggers are started by the main process (as root); children of workers (CGI, PHP) never count
        for (h, _) in helpers.iter().filter(|(_, pp)| *pp == pid).take(8) {
            s.piped = true;
            open_logs(proc_root, *h, true, false, &mut logs);
        }
        // configuration: logs (also of standard installations: piped logs, logs outside /var/log), webroots and
        // domains only for own installations (standard ones are read through the standard configuration paths)
        if let Some((conf, root)) = locate(k, &exe_path, &args, custom) {
            if confs_read.insert(conf.clone()) {
                let info = read_conf(k, &conf, &root);
                s.piped |= info.piped;
                for l in info.logs {
                    if !logs.contains(&l) && std::fs::metadata(&l).is_ok_and(|m| m.is_file()) {
                        logs.push(l);
                    }
                }
                if custom {
                    for t in &info.texts {
                        found.sites.extend(crate::parse_sites(t));
                    }
                }
            }
            s.conf = conf;
        }
        s.logs = logs;
        found.servers.push(s);
    }
    found
}

static CACHE: Mutex<Option<(Instant, Found)>> = Mutex::new(None);

/// `scan("/proc")`, at most once a minute (docroots and the inventory ask for it as well)
pub fn cached() -> Found {
    let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((t, f)) = c.as_ref() {
        if t.elapsed() < Duration::from_secs(60) {
            return f.clone();
        }
    }
    let f = scan("/proc");
    *c = Some((Instant::now(), f.clone()));
    f
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    struct FakeProc {
        dir: PathBuf,
    }

    impl FakeProc {
        fn new(tag: &str) -> FakeProc {
            let dir = std::env::temp_dir().join(format!("weblog-srv-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("proc")).unwrap();
            FakeProc { dir }
        }
        fn proc_root(&self) -> String {
            self.dir.join("proc").to_string_lossy().into_owned()
        }
        /// path below the fake file system root
        fn p(&self, rel: &str) -> String {
            format!("{}{rel}", self.dir.join("fs").to_string_lossy())
        }
        fn file(&self, rel: &str, content: &str) -> String {
            let p = self.p(rel);
            std::fs::create_dir_all(Path::new(&p).parent().unwrap()).unwrap();
            std::fs::write(&p, content).unwrap();
            p
        }
        fn process(&self, pid: i32, ppid: i32, comm: &str, exe: &str, cmdline: &[&str], fds: &[&str]) {
            self.process_as(0, pid, ppid, comm, exe, cmdline, fds)
        }
        #[allow(clippy::too_many_arguments)]
        fn process_as(&self, uid: u32, pid: i32, ppid: i32, comm: &str, exe: &str, cmdline: &[&str], fds: &[&str]) {
            let d = self.dir.join("proc").join(pid.to_string());
            std::fs::create_dir_all(d.join("fd")).unwrap();
            std::fs::write(d.join("status"), format!("Name: {comm}\nUid: {uid} {uid} {uid} {uid}\n")).unwrap();
            std::fs::write(d.join("comm"), format!("{comm}\n")).unwrap();
            std::fs::write(d.join("stat"), format!("{pid} ({comm}) S {ppid} {pid} {pid} 0 -1")).unwrap();
            std::fs::write(d.join("cmdline"), cmdline.join("\0")).unwrap();
            symlink(exe, d.join("exe")).unwrap();
            symlink("/", d.join("root")).unwrap();
            for (i, f) in fds.iter().enumerate() {
                symlink(f, d.join("fd").join((i + 3).to_string())).unwrap();
            }
        }
    }

    impl Drop for FakeProc {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn names() {
        for (n, k) in [("httpd", "apache"), ("apache2", "apache"), ("httpd-prefork", "apache"), ("httpd2-worker", "apache"), ("nginx", "nginx"),
            ("openresty", "nginx"), ("lighttpd", "lighttpd"), ("caddy", "caddy"), ("lshttpd", "litespeed"), ("litespeed", "litespeed"), ("h2o", "h2o")] {
            assert_eq!(kind(n), Some(k), "{n}");
        }
        for n in ["httpdns", "php-fpm", "bash", "nginx-exporter", "node"] {
            assert_eq!(kind(n), None, "{n}");
        }
        for n in ["access_log", "access.log", "ssl_access_log", "shop_access.log", "access_ssl_log", "proxy_access_ssl_log", "www.example.com.log", "requests_log"] {
            assert!(access_name(n), "{n}");
        }
        for n in ["error_log", "error.log", "ssl_error_log", "modsec_audit.log", "ssl_request_log", "suexec_log", "rewrite.log", "mod_jk.log",
            "httpd.pid", "php-fpm.sock", "data.db"] {
            assert!(!access_name(n), "{n}");
        }
    }

    /// self-compiled Apache in its own prefix (ServerRoot with conf/, logs/, Include of a vhost folder, relative log
    /// paths, a piped log) – the case of a real server whose access log the agent never read
    #[test]
    fn self_compiled_apache() {
        let fp = FakeProc::new("apache");
        let root = fp.p("/users/apache2.4.69");
        fp.file("/users/apache2.4.69/bin/httpd", "");
        let access = fp.file("/users/apache2.4.69/logs/access_log", "");
        let vhost_log = fp.file("/srv/web/shop/logs/shop_access.log", "");
        let error = fp.file("/users/apache2.4.69/logs/error_log", "");
        std::fs::create_dir_all(fp.p("/srv/web/shop/htdocs")).unwrap();
        std::fs::create_dir_all(fp.p("/users/apache2.4.69/htdocs")).unwrap();
        fp.file(
            "/users/apache2.4.69/conf/httpd.conf",
            &format!(
                "ServerRoot \"{root}\"\nListen 80\nServerName main.example.org\nDocumentRoot \"{root}/htdocs\"\nErrorLog \"logs/error_log\"\n\
                 CustomLog \"logs/access_log\" combined\nCustomLog \"|/usr/bin/logger -t httpd\" combined\nInclude conf/vhosts/*.conf\n\
                 IncludeOptional conf/missing/*.conf\n"
            ),
        );
        fp.file(
            "/users/apache2.4.69/conf/vhosts/shop.conf",
            &format!("<VirtualHost *:443>\n  ServerName shop.example.org\n  DocumentRoot {}\n  CustomLog {} combined\n</VirtualHost>\n", fp.p("/srv/web/shop/htdocs"), vhost_log),
        );
        let exe = format!("{root}/bin/httpd");
        // main process holds the error log and the main access log, a worker the same; the vhost log only via the configuration
        fp.process(900, 1, "httpd", &exe, &[&exe, "-k", "start"], &["/dev/null", &error, &access, "pipe:[4711]", "socket:[99]", "/var/tmp/x.log (deleted)"]);
        fp.process_as(33, 901, 900, "httpd", &exe, &[&exe, "-k", "start"], &["/dev/null", &error, &access]);
        fp.process(902, 900, "httpd", &exe, &[&exe, "-k", "start"], &[&access]);
        fp.process(50, 1, "bash", "/usr/bin/bash", &["bash"], &[]);
        let f = scan(&fp.proc_root());
        assert_eq!(f.servers.len(), 1, "{f:?}");
        let s = &f.servers[0];
        assert_eq!((s.name.as_str(), s.exe.as_str(), s.pid, s.custom, s.piped), ("apache", exe.as_str(), 900, true, true));
        assert_eq!(s.conf, format!("{root}/conf/httpd.conf"));
        let mut logs = s.logs.clone();
        logs.sort();
        let mut want = vec![access.clone(), vhost_log.clone()];
        want.sort();
        assert_eq!(logs, want, "access logs only, no error log, pipe, socket or deleted file");
        let sites: HashMap<String, String> = f.sites.into_iter().collect();
        assert_eq!(sites.get(&fp.p("/srv/web/shop/htdocs")).map(String::as_str), Some("shop.example.org"));
        assert_eq!(sites.get(&format!("{root}/htdocs")).map(String::as_str), Some("main.example.org"));
    }

    /// nginx built into /opt (prefix layout sbin/, conf/, logs/), started with -c; a log helper (rotatelogs) of an
    /// Apache with dated files; a server in a container (path names another file) is not taken
    #[test]
    fn nginx_under_opt_and_log_helpers() {
        let fp = FakeProc::new("nginx");
        let prefix = fp.p("/opt/nginx");
        let exe = format!("{prefix}/sbin/nginx");
        let conf = fp.p("/opt/nginx/conf/nginx.conf");
        let access = fp.file("/opt/nginx/logs/access.log", "");
        let site_log = fp.file("/opt/nginx/logs/blog.log", "");
        std::fs::create_dir_all(fp.p("/opt/nginx/html/blog")).unwrap();
        fp.file(
            "/opt/nginx/conf/nginx.conf",
            "worker_processes 2;\nhttp {\n  access_log logs/access.log combined;\n  include sites/*.conf;\n}\n",
        );
        fp.file(
            "/opt/nginx/conf/sites/blog.conf",
            &format!("server {{\n  server_name blog.example.org;\n  root {};\n  access_log {site_log};\n  access_log syslog:server=unix:/dev/log;\n}}\n", fp.p("/opt/nginx/html/blog")),
        );
        // nginx rewrites its title: one word list with blanks
        fp.process(700, 1, "nginx", &exe, &[&format!("nginx: master process {exe} -c {conf}")], &[&access]);
        fp.process_as(33, 701, 700, "nginx", &exe, &["nginx: worker process"], &[&access, &site_log]);
        // Apache from the distribution with a piped, date-rotated log
        let dated = fp.file("/var/log/web/access_log.20261208", "");
        let other = fp.file("/var/log/web/error_log.20261208", "");
        fp.process(800, 1, "httpd-prefork", "/usr/sbin/httpd-prefork", &["/usr/sbin/httpd-prefork", "-DSYSTEMD"], &[]);
        fp.process(810, 800, "rotatelogs", "/usr/sbin/rotatelogs", &["rotatelogs"], &[&dated, &other]);
        // an open log that no longer exists under its path (rotated away and removed) is not taken
        fp.process(960, 1, "lighttpd", "/usr/sbin/lighttpd", &["lighttpd", "-D"], &[&fp.p("/var/log/gone/access.log")]);
        // a server name started by an ordinary user with a file of its choice open, busybox httpd: ignored
        let forged = fp.file("/home/u/access.log", "");
        fp.process_as(1000, 970, 1, "nginx", "/home/u/nginx", &["nginx"], &[&forged]);
        fp.process(980, 1, "httpd", "/bin/busybox", &["httpd", "-f"], &[]);

        let f = scan(&fp.proc_root());
        let by = |pid: i32| f.servers.iter().find(|s| s.pid == pid).unwrap_or_else(|| panic!("{pid} missing: {f:?}"));
        let n = by(700);
        assert_eq!((n.name.as_str(), n.custom, n.conf.as_str(), n.piped), ("nginx", true, conf.as_str(), true));
        let mut logs = n.logs.clone();
        logs.sort();
        let mut want = vec![access.clone(), site_log.clone()];
        want.sort();
        assert_eq!(logs, want);
        assert!(f.sites.iter().any(|(r, d)| r == &fp.p("/opt/nginx/html/blog") && d == "blog.example.org"), "{:?}", f.sites);
        let a = by(800);
        assert_eq!((a.name.as_str(), a.custom, a.piped), ("apache", false, true));
        assert_eq!(a.logs, vec![dated.clone()], "dated file of the log helper, not its error log");
        assert!(by(960).logs.is_empty(), "open file gone from its path");
        assert!(f.servers.iter().all(|s| s.pid != 970 && s.pid != 980), "{f:?}");
        assert_eq!(f.servers.len(), 3, "workers are no servers of their own");
    }

    /// review 0.9.14: what an ordinary user, the web user (code in a worker, CGI) or a container could do to make the
    /// agent read a file of their choice – none of it is taken
    #[test]
    fn forged_servers_and_files_ignored() {
        use std::os::unix::fs::PermissionsExt;
        let fp = FakeProc::new("forged");
        let exe = fp.p("/opt/apache/bin/httpd");
        fp.file("/opt/apache/bin/httpd", "");
        let access = fp.file("/opt/apache/logs/access_log", "");
        // a file the web user can write (here: writable by others) held open by a worker
        let forged = fp.file("/var/www/uploads/x_access.log", "");
        std::fs::set_permissions(&forged, std::fs::Permissions::from_mode(0o666)).unwrap();
        let forged2 = fp.file("/var/www/uploads/y.log", "");
        fp.process(900, 1, "httpd", &exe, &[&exe], &[&access]);
        fp.process_as(33, 901, 900, "httpd", &exe, &[&exe], &[&access, &forged]);
        // a "rotatelogs" started by a worker (CGI/PHP) and one run by the web user under the main process
        fp.process_as(33, 910, 901, "rotatelogs", "/usr/bin/rotatelogs", &["rotatelogs"], &[&forged2]);
        fp.process_as(33, 911, 900, "rotatelogs", "/usr/bin/rotatelogs", &["rotatelogs"], &[&forged2]);
        // root process named nginx whose program is something else (SUID program started through a link "nginx")
        fp.process(920, 1, "nginx", "/usr/bin/su", &["nginx"], &[&forged2]);
        // root nginx in a container (other root directory) holding a file that exists under the same path here
        fp.process(930, 1, "nginx", "/usr/sbin/nginx", &["nginx"], &[&forged2]);
        let d = fp.dir.join("proc/930/root");
        std::fs::remove_file(&d).unwrap();
        symlink(fp.p("/var"), &d).unwrap();
        let f = scan(&fp.proc_root());
        assert_eq!(f.servers.len(), 1, "{f:?}");
        assert_eq!(f.servers[0].logs, vec![access.clone()], "{f:?}");
        assert!(!f.servers[0].piped, "no log helper of the main process run by root");
    }

    #[test]
    fn conf_reading_bounded() {
        let fp = FakeProc::new("conf");
        // a FIFO as configuration file must not hang, Include loops end, thousands of Include lines are capped
        let fifo = fp.p("/conf/fifo.conf");
        std::fs::create_dir_all(fp.p("/conf")).unwrap();
        let c = std::ffi::CString::new(fifo.clone()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
        let main = fp.p("/conf/httpd.conf");
        let mut text = format!("Include {fifo}
Include {main}
CustomLog /srv/logs/access_log combined
");
        for i in 0..10_000 {
            text.push_str(&format!("Include {}/conf/none{i}/*.conf
", fp.p("")));
        }
        std::fs::write(&main, text).unwrap();
        let t = Instant::now();
        let info = read_conf("apache", &main, &fp.p(""));
        assert_eq!(info.logs, vec!["/srv/logs/access_log".to_string()]);
        assert_eq!(info.texts.len(), 1);
        assert!(t.elapsed() < Duration::from_secs(5));
        assert!(read_small(Path::new(&fifo)).is_none(), "FIFO opened non-blocking and refused");
        assert!(read_conf("apache", &fifo, "").texts.is_empty());
        // glob with many stars on a long name: no exponential matching
        let long = "a".repeat(200);
        fp.file(&format!("/g/{long}"), "");
        let t = Instant::now();
        assert!(expand(&format!("{}/*a*a*a*a*a*a*a*a*a*a*a*a*b", fp.p("/g")), 10).is_empty());
        assert_eq!(expand(&format!("{}/*a*a*", fp.p("/g")), 10).len(), 1);
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn locate_and_expand() {
        let fp = FakeProc::new("loc");
        let a = fp.file("/conf/a.conf", "");
        fp.file("/conf/b.conf", "");
        fp.file("/conf/x.txt", "");
        let pat = format!("{}/*.conf", fp.p("/conf"));
        assert_eq!(expand(&pat, 10).len(), 2);
        assert_eq!(expand(&fp.p("/conf"), 10).len(), 3, "a folder includes all its files");
        assert_eq!(expand(&a, 10), vec![PathBuf::from(&a)]);
        assert!(expand(&fp.p("/nope/*.conf"), 10).is_empty());
        assert_eq!(prefix_of("/usr/local/apache2/bin/httpd").as_deref(), Some("/usr/local/apache2"));
        assert_eq!(prefix_of("/opt/nginx/sbin/nginx").as_deref(), Some("/opt/nginx"));
        assert_eq!(prefix_of("/sbin/nginx"), None);
        let args: Vec<String> = ["httpd", "-d", "/srv/a", "-f", "conf/x.conf"].iter().map(|s| s.to_string()).collect();
        assert_eq!(arg(&args, "-f").as_deref(), Some("conf/x.conf"));
        assert_eq!(join("/srv/a", "conf/x.conf"), "/srv/a/conf/x.conf");
    }
}
