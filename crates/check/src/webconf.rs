//! Plan B4 (hardening of web servers and proxies): read-only configuration model for nginx, Apache, PHP-FPM, HAProxy
//! and Caddy. This module only parses; the findings come from `webhard.rs` (hygiene) and `svcconf.rs` (listener based).
//!
//! Rules (plan B4 section 3.3, guide-lines "host never at risk"):
//! * only reading through [`Rd`] (= `FsRoot`): regular files only (no FIFO, device, socket; symlinks are resolved by the
//!   `FsRoot`, a link to `/dev/zero` is not a regular file and is skipped), file size <= 1 MiB (larger = skipped, never
//!   truncated), no access below remote mounts (NFS, CIFS, FUSE ...: a hanging server must not hang the agent);
//! * limits per server, all constants: 200 files, include depth 8, 50 000 lines per file, nesting 32, 300 000 tokens and a
//!   time budget of 1 s; when the time is over nothing is reported (`Budget::timed_out`), never a partial result;
//! * a file with unbalanced blocks is discarded as a whole (`Budget::errors`), never a partial result;
//! * nothing is ever started (no `nginx -t`, no `apachectl -S`), nothing is connected.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use tyrosd_core::rootfs::{FsRoot, Kind};

use crate::app::SMALL;
use crate::exposure::{Bound, Proc};

pub const MAX_FILES: usize = 200;
pub const MAX_DEPTH: usize = 8;
pub const MAX_LINES: usize = 50_000;
pub const MAX_NEST: usize = 32;
pub const MAX_TOKENS: usize = 300_000;
pub const BUDGET_MS: u64 = 1000;
const MAX_LIST: usize = 500;

// ---------------------------------------------------------------------------------------------
// Which server is this process?

#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
pub enum Srv {
    Nginx,
    Apache,
    PhpFpm,
    Caddy,
    Haproxy,
}

impl Srv {
    pub fn name(self) -> &'static str {
        match self {
            Srv::Nginx => "nginx",
            Srv::Apache => "Apache",
            Srv::PhpFpm => "PHP-FPM",
            Srv::Caddy => "Caddy",
            Srv::Haproxy => "HAProxy",
        }
    }
}

fn base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// Server kind of a process (by `comm`, executable and the first word of the command line, which a server may have
/// replaced by a title such as `nginx: master process`)
pub fn srv_of(p: &Proc) -> Option<Srv> {
    let first = p.args.first().map(|a| base(a.split_whitespace().next().unwrap_or("")).trim_end_matches(':').to_string()).unwrap_or_default();
    let exe = base(p.exe.trim_end_matches(" (deleted)")).to_string();
    for n in [p.comm.as_str(), exe.as_str(), first.as_str()] {
        let n = n.trim_end_matches(':');
        let k = match n {
            "nginx" | "openresty" | "angie" => Some(Srv::Nginx),
            "apache2" | "httpd" | "apache" => Some(Srv::Apache),
            "caddy" => Some(Srv::Caddy),
            _ if n.starts_with("httpd.") => Some(Srv::Apache),
            _ if n.starts_with("php-fpm") || (n.starts_with("php") && n.ends_with("-fpm")) => Some(Srv::PhpFpm),
            _ if n == "haproxy" || n.starts_with("haproxy-") => Some(Srv::Haproxy),
            _ => None,
        };
        if k.is_some() {
            return k;
        }
    }
    None
}

/// All words of the command line (a changed process title arrives as one string; split it again)
pub fn words(p: &Proc) -> Vec<String> {
    p.args.iter().flat_map(|a| a.split_whitespace().map(str::to_string)).collect()
}

/// Value of an option (`-c file`, `--config=file`) in the command line; all occurrences
pub fn opt_values(p: &Proc, names: &[&str]) -> Vec<String> {
    let w = words(p);
    let mut out = Vec::new();
    for (i, a) in w.iter().enumerate() {
        for n in names {
            if a == n {
                if let Some(v) = w.get(i + 1) {
                    out.push(v.trim_matches('"').to_string());
                }
            } else if let Some(v) = a.strip_prefix(&format!("{n}=")) {
                out.push(v.trim_matches('"').to_string());
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Reading

/// Remote file system types: reading below them may hang forever (D state), so they are never touched
fn remote_fstype(t: &str) -> bool {
    matches!(t, "nfs" | "nfs4" | "cifs" | "smb3" | "smbfs" | "ceph" | "glusterfs" | "9p" | "afs" | "ncpfs" | "davfs" | "lustre" | "gpfs" | "beegfs" | "ocfs2") || t.starts_with("fuse") && t != "fusectl"
}

fn unescape_mount(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            let v = (b[i + 1] - b'0') as u32 * 64 + (b[i + 2] - b'0') as u32 * 8 + (b[i + 3] - b'0') as u32;
            out.push(v as u8);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Mount points of remote file systems from the text of `/proc/<pid>/mountinfo` (the root `/` is not listed)
pub fn remote_mounts(mountinfo: &str) -> Vec<String> {
    let mut v = Vec::new();
    for l in mountinfo.lines().take(5000) {
        let Some((left, right)) = l.split_once(" - ") else { continue };
        let Some(mp) = left.split_whitespace().nth(4) else { continue };
        let fst = right.split_whitespace().next().unwrap_or("");
        let mp = unescape_mount(mp);
        if mp != "/" && remote_fstype(fst) {
            v.push(mp.trim_end_matches('/').to_string());
        }
    }
    v
}

/// Reader: regular files and directories through the `FsRoot`, never below a remote mount
pub struct Rd<'a> {
    pub fs: &'a FsRoot,
    remote: Vec<String>,
}

impl<'a> Rd<'a> {
    pub fn new(fs: &'a FsRoot) -> Rd<'a> {
        Rd { fs, remote: Vec::new() }
    }
    pub fn with_remote(fs: &'a FsRoot, remote: Vec<String>) -> Rd<'a> {
        Rd { fs, remote }
    }
    /// Reader for the file system a process sees: the mount table of that process (`pid`) names the remote mounts
    pub fn for_proc(fs: &'a FsRoot, pid: Option<i32>) -> Rd<'a> {
        let path = match (fs.is_host_root(), pid) {
            (true, _) => Some("/proc/self/mountinfo".to_string()),
            (false, Some(p)) if fs.is_contained() => Some(format!("/proc/{p}/mountinfo")),
            _ => None,
        };
        let remote = path
            .and_then(|p| {
                use std::io::Read;
                let mut b = Vec::new();
                std::fs::File::open(p).ok()?.take(1 << 20).read_to_end(&mut b).ok()?;
                Some(remote_mounts(&String::from_utf8_lossy(&b)))
            })
            .unwrap_or_default();
        Rd { fs, remote }
    }
    pub fn is_remote(&self, p: &str) -> bool {
        self.remote.iter().any(|m| p == m || p.strip_prefix(m.as_str()).is_some_and(|r| r.starts_with('/')))
    }
    pub fn kind(&self, p: &str) -> Option<Kind> {
        if self.is_remote(p) {
            return None;
        }
        self.fs.kind(p)
    }
    pub fn is_dir(&self, p: &str) -> bool {
        self.kind(p) == Some(Kind::Dir)
    }
    /// Regular file up to 1 MiB as text (anything else, also larger: `None`)
    pub fn read(&self, p: &str) -> Option<String> {
        if self.kind(p)? != Kind::File {
            return None;
        }
        self.fs.read_string(p, SMALL)
    }
    /// Entries of a directory (at most `max`); nothing below remote mounts
    pub fn list(&self, dir: &str, max: usize) -> Vec<(String, Kind)> {
        if self.is_remote(dir) {
            return Vec::new();
        }
        self.fs.read_dir(if dir.is_empty() { "/" } else { dir }, max)
    }
}

pub fn dirname(p: &str) -> String {
    match p.rsplit_once('/') {
        Some(("", _)) => "/".to_string(),
        Some((d, _)) => d.to_string(),
        None => ".".to_string(),
    }
}

/// Joins `rel` to `dir` and removes `.`/`..`/doubled slashes (no file system access; cannot leave the root)
pub fn join(dir: &str, rel: &str) -> String {
    let full = if rel.starts_with('/') { rel.to_string() } else { format!("{dir}/{rel}") };
    let mut parts: Vec<&str> = Vec::new();
    for c in full.split('/') {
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

pub fn wild(pat: &[u8], s: &[u8]) -> bool {
    match (pat.first(), s.first()) {
        (None, None) => true,
        (Some(b'*'), _) => wild(&pat[1..], s) || (!s.is_empty() && wild(pat, &s[1..])),
        (Some(b'?'), Some(_)) => wild(&pat[1..], &s[1..]),
        (Some(a), Some(b)) if a == b => wild(&pat[1..], &s[1..]),
        _ => false,
    }
}

/// Files below a directory (depth <= `depth`, at most `cap`), sorted
fn dir_files(rd: &Rd, dir: &str, depth: usize, cap: usize, out: &mut Vec<String>) {
    let mut e = rd.list(dir, MAX_LIST);
    e.sort_by(|a, b| a.0.cmp(&b.0));
    for (n, k) in e {
        if out.len() >= cap {
            return;
        }
        let p = format!("{}/{n}", dir.trim_end_matches('/'));
        match k {
            Kind::Dir if depth > 1 => dir_files(rd, &p, depth - 1, cap, out),
            Kind::Dir => {}
            _ => out.push(p),
        }
    }
}

/// `dir/*.conf` (wildcards only in the last component), a plain file, or a directory (all files below it); sorted.
/// Symlinks are listed (Debian `sites-enabled`); whether they lead to a regular file is decided when reading.
pub fn expand(rd: &Rd, pat: &str) -> Vec<String> {
    if pat.contains(['*', '?', '[']) {
        let (dir, name) = pat.rsplit_once('/').unwrap_or(("", pat));
        if dir.contains(['*', '?', '[']) {
            return Vec::new();
        }
        let mut v: Vec<String> = Vec::new();
        for (n, k) in rd.list(if dir.is_empty() { "/" } else { dir }, MAX_LIST) {
            if wild(name.as_bytes(), n.as_bytes()) {
                if k == Kind::Dir {
                    dir_files(rd, &format!("{dir}/{n}"), 2, MAX_FILES, &mut v);
                } else {
                    v.push(format!("{dir}/{n}"));
                }
            }
        }
        v.sort();
        v.truncate(MAX_FILES);
        v
    } else {
        match rd.kind(pat) {
            Some(Kind::Dir) => {
                let mut v = Vec::new();
                dir_files(rd, pat, 3, MAX_FILES, &mut v);
                v
            }
            Some(Kind::File) => vec![pat.to_string()],
            _ => Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Budget and node tree

#[derive(Debug)]
pub struct Budget {
    deadline: Instant,
    pub files: usize,
    pub tokens: usize,
    /// time budget used up: the result must not be used
    pub timed_out: bool,
    /// more than `MAX_FILES` files or deeper than `MAX_DEPTH`: the result is incomplete (presence based findings only)
    pub capped: bool,
    /// files discarded because of unbalanced blocks
    pub errors: usize,
    /// includes that cannot be resolved (variables, wildcards in a directory name)
    pub unresolved: usize,
    /// files that could not be read (too large, no regular file, remote mount)
    pub skipped: usize,
}

impl Budget {
    pub fn new() -> Budget {
        Budget::with_ms(BUDGET_MS)
    }
    pub fn with_ms(ms: u64) -> Budget {
        Budget { deadline: Instant::now() + Duration::from_millis(ms), files: 0, tokens: 0, timed_out: false, capped: false, errors: 0, unresolved: 0, skipped: 0 }
    }
    fn over(&mut self) -> bool {
        if self.tokens > MAX_TOKENS || Instant::now() >= self.deadline {
            self.timed_out = true;
        }
        self.timed_out
    }
    /// no limit hit: "directive missing" can be trusted
    pub fn complete(&self) -> bool {
        !self.timed_out && !self.capped
    }
}

impl Default for Budget {
    fn default() -> Self {
        Budget::new()
    }
}

#[derive(Clone, Debug, Default)]
pub struct Node {
    /// directive or section name, lower case for Apache
    pub name: String,
    pub args: Vec<String>,
    pub kids: Vec<Node>,
    pub file: String,
    pub line: usize,
    pub block: bool,
}

impl Node {
    pub fn arg(&self, i: usize) -> &str {
        self.args.get(i).map(String::as_str).unwrap_or("")
    }
    pub fn at(&self) -> String {
        format!("{}:{}", self.file, self.line)
    }
    /// last direct child directive with this name (the last definition wins)
    pub fn last(&self, name: &str) -> Option<&Node> {
        self.kids.iter().rev().find(|n| n.name == name && !n.block)
    }
    pub fn blocks<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> {
        self.kids.iter().filter(move |n| n.block && n.name == name)
    }
}

/// All nodes of a tree (depth first)
pub fn walk<'a>(nodes: &'a [Node], f: &mut dyn FnMut(&'a Node)) {
    for n in nodes {
        f(n);
        walk(&n.kids, f);
    }
}

#[derive(Debug)]
pub struct Conf {
    pub nodes: Vec<Node>,
    pub main: String,
    pub b: Budget,
}

// ---------------------------------------------------------------------------------------------
// nginx

enum T {
    Word(String),
    Semi,
    Open,
    Close,
}

struct Lx<'a> {
    s: &'a [u8],
    i: usize,
    line: usize,
    toks: usize,
}

impl Lx<'_> {
    fn skip_ws(&mut self) {
        while let Some(&c) = self.s.get(self.i) {
            match c {
                b'\n' => {
                    self.line += 1;
                    self.i += 1;
                }
                b'#' => {
                    while self.s.get(self.i).is_some_and(|c| *c != b'\n') {
                        self.i += 1;
                    }
                }
                c if c.is_ascii_whitespace() => self.i += 1,
                _ => break,
            }
        }
    }

    fn next(&mut self) -> Result<Option<(T, usize)>, ()> {
        self.skip_ws();
        if self.line > MAX_LINES {
            return Err(());
        }
        let line = self.line;
        let Some(&c) = self.s.get(self.i) else { return Ok(None) };
        self.toks += 1;
        if self.toks > MAX_TOKENS {
            return Err(());
        }
        let t = match c {
            b';' => {
                self.i += 1;
                T::Semi
            }
            b'{' => {
                self.i += 1;
                T::Open
            }
            b'}' => {
                self.i += 1;
                T::Close
            }
            b'"' | b'\'' => {
                self.i += 1;
                let mut w = Vec::new();
                loop {
                    let Some(&d) = self.s.get(self.i) else { return Err(()) };
                    self.i += 1;
                    if d == b'\\' {
                        if let Some(&e) = self.s.get(self.i) {
                            self.i += 1;
                            if e == b'\n' {
                                self.line += 1;
                            }
                            if e != b'"' && e != b'\'' && e != b'\\' {
                                w.push(b'\\');
                            }
                            w.push(e);
                        }
                    } else if d == c {
                        break;
                    } else {
                        if d == b'\n' {
                            self.line += 1;
                        }
                        w.push(d);
                    }
                }
                T::Word(String::from_utf8_lossy(&w).into_owned())
            }
            _ => {
                let st = self.i;
                while let Some(&d) = self.s.get(self.i) {
                    if d == b'$' && self.s.get(self.i + 1) == Some(&b'{') {
                        // ${name} belongs to the word
                        while self.s.get(self.i).is_some_and(|x| *x != b'}') {
                            self.i += 1;
                        }
                        self.i += 1;
                        continue;
                    }
                    if d.is_ascii_whitespace() || matches!(d, b';' | b'{' | b'}') {
                        break;
                    }
                    self.i += 1;
                }
                if self.i == st {
                    self.i += 1;
                }
                T::Word(String::from_utf8_lossy(&self.s[st..self.i.min(self.s.len())]).into_owned())
            }
        };
        Ok(Some((t, line)))
    }

    /// after `{` of a `*_by_lua_block`: skip the Lua code up to the matching `}` (strings and comments aware)
    fn skip_lua(&mut self) -> Result<(), ()> {
        let mut depth = 1usize;
        while let Some(&c) = self.s.get(self.i) {
            self.i += 1;
            match c {
                b'\n' => {
                    self.line += 1;
                    if self.line > MAX_LINES {
                        return Err(());
                    }
                }
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(());
                    }
                }
                b'"' | b'\'' => {
                    while let Some(&d) = self.s.get(self.i) {
                        self.i += 1;
                        if d == b'\\' {
                            self.i += 1;
                        } else if d == c || d == b'\n' {
                            if d == b'\n' {
                                self.line += 1;
                            }
                            break;
                        }
                    }
                }
                b'-' if self.s.get(self.i) == Some(&b'-') => {
                    self.i += 1;
                    if self.s[self.i..].starts_with(b"[[") {
                        match self.s[self.i..].windows(2).position(|w| w == b"]]") {
                            Some(p) => {
                                self.line += self.s[self.i..self.i + p].iter().filter(|x| **x == b'\n').count();
                                self.i += p + 2;
                            }
                            None => return Err(()),
                        }
                    } else {
                        while self.s.get(self.i).is_some_and(|x| *x != b'\n') {
                            self.i += 1;
                        }
                    }
                }
                _ => {}
            }
        }
        Err(())
    }
}

fn parse_nginx_block(lx: &mut Lx, depth: usize, top: bool, file: &str) -> Result<Vec<Node>, ()> {
    let mut out = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut wline = 0usize;
    loop {
        match lx.next()? {
            None => return if top && words.is_empty() { Ok(out) } else { Err(()) },
            Some((T::Word(w), l)) => {
                if words.is_empty() {
                    wline = l;
                }
                words.push(w);
            }
            Some((T::Semi, _)) => {
                if !words.is_empty() {
                    let name = words.remove(0);
                    out.push(Node { name, args: std::mem::take(&mut words), kids: Vec::new(), file: file.to_string(), line: wline, block: false });
                }
            }
            Some((T::Open, _)) => {
                if words.is_empty() || depth >= MAX_NEST {
                    return Err(());
                }
                let name = words.remove(0);
                let args = std::mem::take(&mut words);
                let kids = if name.ends_with("_by_lua_block") || name == "lua_block" {
                    lx.skip_lua()?;
                    Vec::new()
                } else {
                    parse_nginx_block(lx, depth + 1, false, file)?
                };
                out.push(Node { name, args, kids, file: file.to_string(), line: wline, block: true });
            }
            Some((T::Close, _)) => {
                if top || !words.is_empty() {
                    return Err(());
                }
                return Ok(out);
            }
        }
    }
}

/// Parses one nginx file (no includes). `None` = unbalanced/too large → file discarded
pub fn parse_nginx(text: &str, file: &str) -> Option<Vec<Node>> {
    let mut lx = Lx { s: text.as_bytes(), i: 0, line: 1, toks: 0 };
    parse_nginx_block(&mut lx, 0, true, file).ok()
}

struct Res<'a, 'b> {
    rd: &'a Rd<'a>,
    b: &'b mut Budget,
    stack: Vec<String>,
    apache: bool,
    prefix: String,
    main: String,
}

impl Res<'_, '_> {
    fn load(&mut self, path: &str, depth: usize) -> Vec<Node> {
        if self.stack.iter().any(|s| s == path) {
            return Vec::new();
        }
        if self.b.files >= MAX_FILES {
            self.b.capped = true;
            return Vec::new();
        }
        if self.b.over() {
            return Vec::new();
        }
        self.b.files += 1;
        let Some(text) = self.rd.read(path) else {
            self.b.skipped += 1;
            return Vec::new();
        };
        let parsed = if self.apache { parse_apache(&text, path) } else { parse_nginx(&text, path) };
        let Some(nodes) = parsed else {
            self.b.errors += 1;
            return Vec::new();
        };
        self.stack.push(path.to_string());
        let r = self.resolve(nodes, depth);
        self.stack.pop();
        r
    }

    fn resolve(&mut self, nodes: Vec<Node>, depth: usize) -> Vec<Node> {
        let mut out = Vec::with_capacity(nodes.len());
        for mut n in nodes {
            if self.b.over() {
                break;
            }
            if self.apache && !n.block && n.name == "serverroot" {
                if let Some(a) = n.args.first() {
                    if !a.contains("${") {
                        self.prefix = join("/", a);
                    }
                }
            }
            let is_inc = !n.block && if self.apache { n.name == "include" || n.name == "includeoptional" } else { n.name == "include" };
            if is_inc {
                let Some(pat) = n.args.first().cloned() else { continue };
                if pat.contains("${") || pat.contains('$') {
                    self.b.unresolved += 1;
                    continue;
                }
                if depth >= MAX_DEPTH {
                    self.b.capped = true;
                    continue;
                }
                // candidates: relative to the prefix (nginx: folder of the main file; Apache: ServerRoot), then the main file's folder
                let mut files = expand(self.rd, &join(&self.prefix, &pat));
                if files.is_empty() && !pat.starts_with('/') {
                    files = expand(self.rd, &join(&dirname(&self.main), &pat));
                }
                for f in files {
                    out.extend(self.load(&f, depth + 1));
                }
            } else if n.block {
                n.kids = self.resolve(std::mem::take(&mut n.kids), depth);
                out.push(n);
            } else {
                out.push(n);
            }
        }
        out
    }
}

fn load_tree(rd: &Rd, main: &str, mut b: Budget, apache: bool) -> Option<Conf> {
    let prefix = if apache {
        if let Some(r) = main.strip_suffix("/conf/httpd.conf") {
            r.to_string()
        } else {
            dirname(main)
        }
    } else {
        dirname(main)
    };
    let nodes = {
        let mut r = Res { rd, b: &mut b, stack: Vec::new(), apache, prefix, main: main.to_string() };
        if r.rd.kind(main) != Some(Kind::File) {
            return None;
        }
        r.load(main, 0)
    };
    if b.files == 0 || (nodes.is_empty() && (b.errors > 0 || b.skipped > 0)) {
        return None;
    }
    Some(Conf { nodes, main: main.to_string(), b })
}

pub fn load_nginx(rd: &Rd, main: &str, b: Budget) -> Option<Conf> {
    load_tree(rd, main, b, false)
}

// ---------------------------------------------------------------------------------------------
// Apache

fn apache_words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut inq: Option<char> = None;
    let mut have = false;
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match (inq, c) {
            (Some(q), c) if c == q => inq = None,
            (Some(_), '\\') => {
                if let Some(n) = it.next() {
                    if n != '"' && n != '\'' && n != '\\' {
                        cur.push('\\');
                    }
                    cur.push(n);
                }
            }
            (Some(_), c) => cur.push(c),
            (None, '"') | (None, '\'') => {
                inq = Some(c);
                have = true;
            }
            (None, c) if c.is_whitespace() => {
                if have || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    have = false;
                }
            }
            (None, c) => cur.push(c),
        }
    }
    if have || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Parses one Apache file (no includes). Line continuation `\`, comments only at the start of a line (Apache knows no
/// inline comments), sections `<Name args> … </Name>`. `None` = unbalanced sections → file discarded.
pub fn parse_apache(text: &str, file: &str) -> Option<Vec<Node>> {
    let mut stack: Vec<Node> = Vec::new();
    let mut top: Vec<Node> = Vec::new();
    let mut logical = String::new();
    let mut start = 0usize;
    let mut toks = 0usize;
    let mut n_lines = 0usize;
    for (i, raw) in text.lines().enumerate() {
        n_lines += 1;
        if n_lines > MAX_LINES {
            return None;
        }
        let no = i + 1;
        let t = raw.trim_end_matches('\r');
        if logical.is_empty() {
            start = no;
            let tt = t.trim_start();
            if tt.is_empty() || tt.starts_with('#') {
                continue;
            }
        }
        if let Some(h) = t.strip_suffix('\\') {
            logical.push_str(h);
            logical.push(' ');
            continue;
        }
        logical.push_str(t);
        let line = std::mem::take(&mut logical);
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        toks += 1;
        if toks > MAX_TOKENS {
            return None;
        }
        if let Some(rest) = line.strip_prefix("</") {
            let name = rest.trim_end_matches('>').trim().to_ascii_lowercase();
            let n = stack.pop()?;
            if n.name != name {
                return None;
            }
            match stack.last_mut() {
                Some(p) => p.kids.push(n),
                None => top.push(n),
            }
        } else if line.starts_with('<') && line.ends_with('>') {
            if stack.len() >= MAX_NEST {
                return None;
            }
            let mut w = apache_words(&line[1..line.len() - 1]);
            if w.is_empty() {
                return None;
            }
            let name = w.remove(0).to_ascii_lowercase();
            stack.push(Node { name, args: w, kids: Vec::new(), file: file.to_string(), line: start, block: true });
        } else if line.starts_with('<') {
            return None;
        } else {
            let mut w = apache_words(line);
            if w.is_empty() {
                continue;
            }
            let name = w.remove(0).to_ascii_lowercase();
            let n = Node { name, args: w, kids: Vec::new(), file: file.to_string(), line: start, block: false };
            match stack.last_mut() {
                Some(p) => p.kids.push(n),
                None => top.push(n),
            }
        }
    }
    if !stack.is_empty() {
        return None;
    }
    Some(top)
}

pub fn load_apache(rd: &Rd, main: &str, b: Budget) -> Option<Conf> {
    load_tree(rd, main, b, true)
}

/// Modules named by `LoadModule` (`status_module`) anywhere in the resolved tree
pub fn loaded_modules(nodes: &[Node]) -> HashSet<String> {
    let mut s = HashSet::new();
    walk(nodes, &mut |n| {
        if !n.block && n.name == "loadmodule" {
            if let Some(m) = n.args.first() {
                s.insert(m.to_ascii_lowercase());
            }
        }
    });
    s
}

/// `mod_status.c` / `status_module` → is the module loaded? Core modules always count as loaded.
pub fn module_known(loaded: &HashSet<String>, name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    let n = n.trim_end_matches(".c").trim_end_matches(".cpp");
    let core = matches!(n, "core" | "http_core" | "mod_so" | "prefork" | "worker" | "event" | "mpm_prefork" | "mpm_worker" | "mpm_event" | "mod_core");
    if core {
        return true;
    }
    let short = n.strip_suffix("_module").unwrap_or(n);
    let short = short.strip_prefix("mod_").unwrap_or(short);
    loaded.contains(&format!("{short}_module"))
}

/// The configuration that applies: `<IfModule x>` is replaced by its content when the module is loaded and dropped
/// otherwise; `<IfModule !x>`, `<IfDefine>`, `<If>`, `<IfVersion>`, `<Macro>` … are **not evaluated** (dropped, conservative:
/// no finding from a part whose condition we cannot know).
pub fn apache_effective(nodes: &[Node], loaded: &HashSet<String>) -> Vec<Node> {
    let mut out = Vec::new();
    for n in nodes {
        if !n.block {
            out.push(n.clone());
            continue;
        }
        match n.name.as_str() {
            "ifmodule" => {
                let a = n.arg(0);
                if !a.starts_with('!') && module_known(loaded, a) {
                    out.extend(apache_effective(&n.kids, loaded));
                }
            }
            "ifdefine" | "if" | "ifversion" | "macro" | "elseif" | "else" | "ifsection" | "ifdirective" | "iffile" | "use" => {}
            _ => {
                let mut c = n.clone();
                c.kids = apache_effective(&n.kids, loaded);
                out.push(c);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// PHP-FPM (ini)

#[derive(Clone, Debug)]
pub struct Param {
    pub k: String,
    pub v: String,
    pub file: String,
    pub line: usize,
}

#[derive(Clone, Debug)]
pub struct Pool {
    pub name: String,
    pub params: Vec<Param>,
}

impl Pool {
    pub fn get(&self, k: &str) -> Option<&Param> {
        self.params.iter().rev().find(|p| p.k == k)
    }
}

#[derive(Debug)]
pub struct Fpm {
    pub global: Vec<Param>,
    pub pools: Vec<Pool>,
    pub main: String,
    pub b: Budget,
}

fn ini_value(v: &str) -> String {
    // `;` starts a comment outside quotes
    let mut out = String::new();
    let mut q: Option<char> = None;
    for c in v.chars() {
        match (q, c) {
            (Some(x), c) if c == x => q = None,
            (None, '"') | (None, '\'') => q = Some(c),
            (None, ';') => break,
            (_, c) => out.push(c),
        }
    }
    out.trim().to_string()
}

fn fpm_file(rd: &Rd, path: &str, depth: usize, b: &mut Budget, stack: &mut Vec<String>, main: &str, out: &mut Vec<(String, Vec<Param>)>) {
    if stack.iter().any(|s| s == path) {
        return;
    }
    if b.files >= MAX_FILES {
        b.capped = true;
        return;
    }
    if b.over() {
        return;
    }
    b.files += 1;
    let Some(text) = rd.read(path) else {
        b.skipped += 1;
        return;
    };
    stack.push(path.to_string());
    out.push(("global".into(), Vec::new()));
    let mut cur = out.len() - 1;
    for (i, raw) in text.lines().enumerate() {
        if i >= MAX_LINES {
            b.errors += 1;
            break;
        }
        b.tokens += 1;
        let l = raw.trim();
        if l.is_empty() || l.starts_with(';') || l.starts_with('#') {
            continue;
        }
        if let Some(s) = l.strip_prefix('[').and_then(|x| x.split_once(']')).map(|(n, _)| n.trim().to_string()) {
            out.push((s, Vec::new()));
            cur = out.len() - 1;
            continue;
        }
        let Some((k, v)) = l.split_once('=') else { continue };
        let k = k.trim().to_ascii_lowercase();
        let v = ini_value(v);
        if k == "include" {
            if depth >= MAX_DEPTH {
                b.capped = true;
                continue;
            }
            if v.contains('$') {
                b.unresolved += 1;
                continue;
            }
            let mut files = expand(rd, &join(&dirname(main), &v));
            if files.is_empty() && !v.starts_with('/') {
                files = expand(rd, &join("/usr", &v));
            }
            if files.is_empty() && !v.starts_with('/') {
                files = expand(rd, &join("/", &v));
            }
            for f in files {
                fpm_file(rd, &f, depth + 1, b, stack, main, out);
            }
            continue;
        }
        out[cur].1.push(Param { k, v, file: path.to_string(), line: i + 1 });
    }
    stack.pop();
}

pub fn load_fpm(rd: &Rd, main: &str, mut b: Budget) -> Option<Fpm> {
    if rd.kind(main) != Some(Kind::File) {
        return None;
    }
    let mut secs: Vec<(String, Vec<Param>)> = Vec::new();
    let mut stack = Vec::new();
    fpm_file(rd, main, 0, &mut b, &mut stack, main, &mut secs);
    if b.files == 0 {
        return None;
    }
    let mut global = Vec::new();
    let mut pools: Vec<Pool> = Vec::new();
    for (n, ps) in secs {
        if n == "global" {
            global.extend(ps);
        } else {
            match pools.iter_mut().find(|p| p.name == n) {
                Some(p) => p.params.extend(ps),
                None => pools.push(Pool { name: n, params: ps }),
            }
        }
    }
    Some(Fpm { global, pools, main: main.to_string(), b })
}

// ---------------------------------------------------------------------------------------------
// HAProxy

#[derive(Clone, Debug)]
pub struct HaLine {
    pub w: Vec<String>,
    pub file: String,
    pub line: usize,
}

#[derive(Clone, Debug)]
pub struct HaSec {
    /// `global`, `defaults`, `frontend`, `backend`, `listen` …
    pub kind: String,
    pub name: String,
    pub lines: Vec<HaLine>,
}

const HA_SECTIONS: &[&str] = &["global", "defaults", "frontend", "backend", "listen", "userlist", "resolvers", "peers", "mailers", "cache", "program", "http-errors", "ring", "fcgi-app", "crt-store", "log-forward", "traces", "acme", "process-manager"];

fn strip_ha_comment(l: &str) -> String {
    let mut out = String::new();
    let mut q: Option<char> = None;
    let mut prev_ws = true;
    for c in l.chars() {
        match (q, c) {
            (Some(x), c) if c == x => {
                q = None;
                out.push(c);
            }
            (None, '"') | (None, '\'') => {
                q = Some(c);
                out.push(c);
            }
            (None, '#') if prev_ws => break,
            (_, c) => out.push(c),
        }
        prev_ws = c.is_whitespace();
    }
    out
}

/// `-f` files (or folders: all `*.cfg` files) of HAProxy in this order
pub fn load_haproxy(rd: &Rd, paths: &[String], mut b: Budget) -> Option<(Vec<HaSec>, Budget)> {
    let mut files: Vec<String> = Vec::new();
    for p in paths {
        match rd.kind(p) {
            Some(Kind::Dir) => {
                let mut v: Vec<String> = rd.list(p, MAX_LIST).into_iter().filter(|(n, k)| *k != Kind::Dir && n.ends_with(".cfg")).map(|(n, _)| format!("{}/{n}", p.trim_end_matches('/'))).collect();
                v.sort();
                files.extend(v);
            }
            Some(Kind::File) => files.push(p.clone()),
            _ => {}
        }
    }
    if files.is_empty() {
        return None;
    }
    let mut secs: Vec<HaSec> = Vec::new();
    for f in files.into_iter().take(MAX_FILES) {
        if b.over() {
            break;
        }
        b.files += 1;
        let Some(text) = rd.read(&f) else {
            b.skipped += 1;
            continue;
        };
        for (i, raw) in text.lines().enumerate() {
            if i >= MAX_LINES {
                b.errors += 1;
                break;
            }
            b.tokens += 1;
            let l = strip_ha_comment(raw);
            let w = apache_words(&l);
            if w.is_empty() {
                continue;
            }
            let first = w[0].to_ascii_lowercase();
            // a line that starts a section (only when not indented: HAProxy allows indentation, the keyword decides)
            if HA_SECTIONS.contains(&first.as_str()) && (first != "cache" || w.len() == 2) && (first != "program" || w.len() == 2) {
                secs.push(HaSec { kind: first, name: w.get(1).cloned().unwrap_or_default(), lines: Vec::new() });
                continue;
            }
            if secs.is_empty() {
                secs.push(HaSec { kind: "global".into(), name: String::new(), lines: Vec::new() });
            }
            let mut w = w;
            w[0] = first;
            secs.last_mut().unwrap().lines.push(HaLine { w, file: f.clone(), line: i + 1 });
        }
    }
    if b.timed_out {
        return None;
    }
    Some((secs, b))
}

// ---------------------------------------------------------------------------------------------
// Caddy

/// Administration endpoint of Caddy as declared in the configuration: `Some(None)` = switched off,
/// `Some(Some(port))` = TCP port, `None` = no TCP endpoint declared (unix socket) or not readable
#[derive(Debug, PartialEq, Clone)]
pub enum CaddyAdmin {
    Off,
    Tcp(u16),
    Unix,
}

fn admin_addr(a: &str) -> CaddyAdmin {
    let a = a.trim().trim_matches('"');
    if a.eq_ignore_ascii_case("off") {
        return CaddyAdmin::Off;
    }
    if a.starts_with("unix/") || a.starts_with("unix:") || a.starts_with('/') {
        return CaddyAdmin::Unix;
    }
    match a.rsplit_once(':').and_then(|(_, p)| p.trim_end_matches('/').parse::<u16>().ok()) {
        Some(p) => CaddyAdmin::Tcp(p),
        None => CaddyAdmin::Tcp(2019),
    }
}

/// Reads the admin declaration of a Caddyfile (global options block) or JSON configuration. No declaration = default (`localhost:2019`).
pub fn caddy_admin(text: &str) -> CaddyAdmin {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
        let a = &v["admin"];
        if a["disabled"].as_bool() == Some(true) {
            return CaddyAdmin::Off;
        }
        return match a["listen"].as_str() {
            Some(l) => admin_addr(l),
            None => CaddyAdmin::Tcp(2019),
        };
    }
    // Caddyfile: the global options block is a line `{` before every site block
    let mut depth = 0i32;
    let mut in_global = false;
    let mut seen_site = false;
    for raw in text.lines().take(MAX_LINES) {
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if depth == 0 && l == "{" && !seen_site {
            in_global = true;
            depth = 1;
            continue;
        }
        if depth == 0 {
            seen_site = true;
        }
        if in_global && depth == 1 {
            let mut t = l.split_whitespace();
            if t.next().is_some_and(|k| k == "admin") {
                if let Some(a) = t.next() {
                    if a != "{" {
                        return admin_addr(a);
                    }
                }
            }
        }
        let opens = l.matches('{').count() as i32;
        let closes = l.matches('}').count() as i32;
        depth += opens - closes;
        if depth <= 0 {
            depth = 0;
            in_global = false;
        }
    }
    CaddyAdmin::Tcp(2019)
}

// ---------------------------------------------------------------------------------------------
// Configuration search

/// Default configuration files per server (first existing path counts; command line options come first)
pub fn default_paths(s: Srv) -> &'static [&'static str] {
    match s {
        Srv::Nginx => &["/etc/nginx/nginx.conf", "/usr/local/nginx/conf/nginx.conf", "/usr/local/etc/nginx/nginx.conf", "/usr/local/openresty/nginx/conf/nginx.conf", "/etc/angie/angie.conf"],
        Srv::Apache => &[
            "/etc/apache2/apache2.conf",
            "/etc/httpd/conf/httpd.conf",
            "/etc/apache2/httpd.conf",
            "/usr/local/apache2/conf/httpd.conf",
            "/etc/apache2/conf/httpd.conf",
            "/usr/local/etc/apache24/httpd.conf",
        ],
        Srv::PhpFpm => &["/etc/php-fpm.conf", "/usr/local/etc/php-fpm.conf"],
        Srv::Caddy => &["/etc/caddy/Caddyfile", "/usr/local/etc/caddy/Caddyfile", "/etc/caddy/caddy.json"],
        Srv::Haproxy => &["/etc/haproxy/haproxy.cfg", "/usr/local/etc/haproxy/haproxy.cfg"],
    }
}

/// FPM main files by layout: Debian `/etc/php/<v>/fpm/php-fpm.conf`, Remi `/etc/opt/remi/php<NN>/php-fpm.conf`, Alpine
/// `/etc/php<NN>/php-fpm.conf`, Plesk `/opt/plesk/php/<v>/etc/php-fpm.conf`, cPanel `/opt/cpanel/ea-php<NN>/root/etc/php-fpm.conf`
pub fn fpm_candidates(rd: &Rd) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for (base, tail) in [("/etc/php", "fpm/php-fpm.conf"), ("/etc/opt/remi", "php-fpm.conf"), ("/etc", "php-fpm.conf"), ("/opt/plesk/php", "etc/php-fpm.conf"), ("/opt/cpanel", "root/etc/php-fpm.conf")] {
        let mut ds: Vec<String> = rd.list(base, 200).into_iter().filter(|(_, k)| *k == Kind::Dir).map(|(n, _)| n).collect();
        ds.sort();
        for d in ds {
            if base == "/etc" && !d.starts_with("php") {
                continue;
            }
            let p = format!("{base}/{d}/{tail}");
            if rd.kind(&p) == Some(Kind::File) {
                v.push(p);
            }
        }
    }
    for p in default_paths(Srv::PhpFpm) {
        if rd.kind(p) == Some(Kind::File) {
            v.push(p.to_string());
        }
    }
    v
}

/// Configuration file of a process: option on the command line first, then the layout of the distribution
pub fn config_path(rd: &Rd, s: Srv, p: Option<&Proc>) -> Option<String> {
    let mut cands: Vec<String> = Vec::new();
    if let Some(p) = p {
        match s {
            Srv::Nginx => cands.extend(opt_values(p, &["-c"])),
            Srv::Apache => cands.extend(opt_values(p, &["-f"])),
            Srv::Caddy => cands.extend(opt_values(p, &["--config", "-config"])),
            Srv::Haproxy => cands.extend(opt_values(p, &["-f"])),
            Srv::PhpFpm => {
                cands.extend(opt_values(p, &["-y", "--fpm-config"]));
                // title `php-fpm: master process (/etc/php/8.2/fpm/php-fpm.conf)`
                let j = p.args.join(" ");
                if let Some(a) = j.find('(') {
                    if let Some(z) = j[a..].find(')') {
                        cands.push(j[a + 1..a + z].to_string());
                    }
                }
            }
        }
        if s == Srv::Apache {
            // `-d <ServerRoot>`: conf/httpd.conf below it
            for d in opt_values(p, &["-d"]) {
                cands.push(format!("{}/conf/httpd.conf", d.trim_end_matches('/')));
            }
        }
    }
    let mut seen = HashSet::new();
    for c in cands.into_iter().filter(|c| c.starts_with('/')) {
        if seen.insert(c.clone()) && rd.kind(&c).is_some() {
            return Some(c);
        }
    }
    if s == Srv::PhpFpm {
        return fpm_candidates(rd).into_iter().next();
    }
    default_paths(s).iter().find(|d| rd.kind(d) == Some(Kind::File)).map(|d| d.to_string())
}

/// The instances of a server kind found in the listeners: the host (one group) and every container (one group per PID);
/// at most 10. `true` = container.
pub fn instances<'a>(bounds: &'a [Bound], srv: Srv) -> Vec<(bool, Vec<&'a Bound>)> {
    let mut v: Vec<(bool, i32, Vec<&'a Bound>)> = Vec::new();
    for b in bounds.iter().filter(|b| srv_of(&b.proc) == Some(srv)) {
        let key = if b.proc.foreign { b.proc.pid } else { 0 };
        match v.iter_mut().find(|(f, k, _)| *f == b.proc.foreign && *k == key) {
            Some(e) => e.2.push(b),
            None => v.push((b.proc.foreign, key, vec![b])),
        }
    }
    v.into_iter().take(10).map(|(f, _, g)| (f, g)).collect()
}

/// Configuration file of an instance: a master process of the host with `-c`/`-f` first, then the layout of the distribution
pub fn main_conf(rd: &Rd, srv: Srv, procs: &[Proc], group: &[&Bound], foreign: bool) -> Option<String> {
    let mut cand: Vec<&Proc> = if foreign { Vec::new() } else { procs.iter().filter(|p| srv_of(p) == Some(srv) && !p.foreign).collect() };
    cand.extend(group.iter().map(|b| &b.proc));
    for p in cand {
        if let Some(c) = config_path(rd, srv, Some(p)).filter(|_| match srv {
            Srv::Nginx => !opt_values(p, &["-c"]).is_empty(),
            Srv::Apache => !opt_values(p, &["-f", "-d"]).is_empty(),
            Srv::Caddy => !opt_values(p, &["--config", "-config"]).is_empty(),
            Srv::Haproxy => !opt_values(p, &["-f"]).is_empty(),
            Srv::PhpFpm => true,
        }) {
            return Some(c);
        }
    }
    config_path(rd, srv, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(files: &[(&str, &str)]) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        for (f, body) in files {
            let path = d.path().join(f.trim_start_matches('/'));
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, body).unwrap();
        }
        d
    }
    fn fs_of(d: &tempfile::TempDir) -> FsRoot {
        FsRoot::host(&d.path().to_string_lossy())
    }
    fn names(n: &[Node]) -> Vec<String> {
        n.iter().map(|x| x.name.clone()).collect()
    }

    #[test]
    fn nginx_tokens_comments_quotes_and_one_line() {
        let n = parse_nginx("http { server { listen 80;server_tokens off;\n# autoindex on;\n  add_header X \"a;b\"; } }", "/x").unwrap();
        let s = &n[0].kids[0];
        assert_eq!(names(&s.kids), vec!["listen", "server_tokens", "add_header"]);
        assert_eq!(s.kids[2].args, vec!["X", "a;b"]);
        assert_eq!(s.kids[1].line, 1);
        assert!(!s.kids.iter().any(|k| k.name == "autoindex"));
        // variable braces belong to the word
        let n = parse_nginx("server { return 200 ${host}; }", "/x").unwrap();
        assert_eq!(n[0].kids[0].args, vec!["200", "${host}"]);
    }

    #[test]
    fn nginx_unbalanced_files_are_discarded() {
        assert!(parse_nginx("http { server { listen 80;", "/x").is_none());
        assert!(parse_nginx("http { } }", "/x").is_none());
        assert!(parse_nginx("listen 80", "/x").is_none(), "missing semicolon at the end");
        assert!(parse_nginx("a \"never closed;", "/x").is_none());
        // too deep
        let deep = "a {".repeat(40) + &"}".repeat(40);
        assert!(parse_nginx(&deep, "/x").is_none());
    }

    #[test]
    fn nginx_lua_block_with_brace_in_string() {
        let t = "location / { content_by_lua_block { ngx.say(\"}\") -- don't }\n local t = {1,2} }\n autoindex on; }";
        let n = parse_nginx(t, "/x").unwrap();
        assert_eq!(names(&n[0].kids), vec!["content_by_lua_block", "autoindex"]);
    }

    #[test]
    fn apache_sections_continuation_comments() {
        let t = "# Options Indexes\n<Directory /var/www/>\n  Options Indexes \\\n   FollowSymLinks\n  Require all granted # not a comment\n</Directory>\nServerTokens Prod\n<IfModule mod_dir.c>\nDirectoryIndex a b\n</IfModule>\n";
        let n = parse_apache(t, "/x").unwrap();
        assert_eq!(names(&n), vec!["directory", "servertokens", "ifmodule"]);
        assert_eq!(n[0].kids[0].args, vec!["Indexes", "FollowSymLinks"]);
        assert_eq!(n[0].kids[0].line, 3);
        assert_eq!(n[0].args, vec!["/var/www/"]);
        assert!(parse_apache("<Directory /x>\nOptions None\n", "/x").is_none());
        assert!(parse_apache("<Directory /x>\n</Location>\n", "/x").is_none());
        assert_eq!(parse_apache("<Directory \"/a b/\">\n</Directory>", "/x").unwrap()[0].args, vec!["/a b/"]);
    }

    #[test]
    fn apache_include_relative_to_serverroot_and_unresolved_vars() {
        let d = tree(&[
            ("/etc/apache2/apache2.conf", "Include ports.conf\nIncludeOptional mods-enabled/*.load\nIncludeOptional sites-enabled/*.conf\nIncludeOptional missing/*.conf\nInclude ${APACHE_CONFDIR}/x.conf\n"),
            ("/etc/apache2/ports.conf", "Listen 80\n"),
            ("/etc/apache2/mods-enabled/status.load", "LoadModule status_module /usr/lib/x.so\n"),
            ("/etc/apache2/sites-available/a.conf", "<VirtualHost *:80>\nDocumentRoot /var/www/html\n</VirtualHost>\n"),
        ]);
        std::fs::create_dir_all(d.path().join("etc/apache2/sites-enabled")).unwrap();
        std::os::unix::fs::symlink("../sites-available/a.conf", d.path().join("etc/apache2/sites-enabled/a.conf")).unwrap();
        let fs = fs_of(&d);
        let rd = Rd::new(&fs);
        let c = load_apache(&rd, "/etc/apache2/apache2.conf", Budget::new()).unwrap();
        assert_eq!(names(&c.nodes), vec!["listen", "loadmodule", "virtualhost"]);
        assert_eq!(c.b.unresolved, 1);
        assert!(loaded_modules(&c.nodes).contains("status_module"));
        assert!(c.b.complete());
    }

    #[test]
    fn apache_rhel_layout_serverroot_from_directive() {
        let d = tree(&[
            ("/etc/httpd/conf/httpd.conf", "ServerRoot \"/etc/httpd\"\nInclude conf.modules.d/*.conf\nIncludeOptional conf.d/*.conf\n"),
            ("/etc/httpd/conf.modules.d/00-base.conf", "LoadModule autoindex_module modules/mod_autoindex.so\n"),
            ("/etc/httpd/conf.d/welcome.conf", "<LocationMatch \"^/+$\">\n    Options -Indexes\n</LocationMatch>\n"),
        ]);
        let fs = fs_of(&d);
        let c = load_apache(&Rd::new(&fs), "/etc/httpd/conf/httpd.conf", Budget::new()).unwrap();
        assert_eq!(names(&c.nodes), vec!["serverroot", "loadmodule", "locationmatch"]);
    }

    #[test]
    fn apache_effective_if_module_and_not_evaluated_parts() {
        let t = "LoadModule status_module x\n<IfModule mod_status.c>\nExtendedStatus On\n</IfModule>\n<IfModule !mod_status.c>\nTraceEnable Off\n</IfModule>\n<IfModule mod_nothere.c>\nServerTokens Full\n</IfModule>\n<IfDefine Prod>\nServerSignature On\n</IfDefine>\n<If \"%{x} == 1\">\nTraceEnable On\n</If>\n<VirtualHost *:80>\n<IfModule status_module>\nOptions None\n</IfModule>\n</VirtualHost>\n";
        let n = parse_apache(t, "/x").unwrap();
        let l = loaded_modules(&n);
        let e = apache_effective(&n, &l);
        let mut all = Vec::new();
        walk(&e, &mut |x| all.push(x.name.clone()));
        assert!(all.contains(&"extendedstatus".to_string()) && all.contains(&"options".to_string()));
        for gone in ["traceenable", "servertokens", "serversignature"] {
            assert!(!all.contains(&gone.to_string()), "{gone}");
        }
    }

    #[test]
    fn include_cycle_and_limits_do_not_hang() {
        let d = tree(&[("/etc/nginx/nginx.conf", "include /etc/nginx/a.conf;\nhttp { include /etc/nginx/a.conf; }"), ("/etc/nginx/a.conf", "include /etc/nginx/b.conf;\nserver_tokens off;"), ("/etc/nginx/b.conf", "include /etc/nginx/a.conf;\ninclude /etc/nginx/nginx.conf;")]);
        let fs = fs_of(&d);
        let t0 = Instant::now();
        let c = load_nginx(&Rd::new(&fs), "/etc/nginx/nginx.conf", Budget::new()).unwrap();
        assert!(t0.elapsed() < Duration::from_secs(2));
        assert!(c.b.files <= 8, "cycle detected by the include stack: {}", c.b.files);
        // 5 000 include files: the file counter stops at 200, the result is marked incomplete
        let mut files: Vec<(String, String)> = (0..5000).map(|i| (format!("/etc/nginx/conf.d/{i:05}.conf"), format!("server_tokens off; # {i}"))).collect();
        files.push(("/etc/nginx/nginx.conf".into(), "include conf.d/*.conf;".into()));
        let refs: Vec<(&str, &str)> = files.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let d = tree(&refs);
        let fs = fs_of(&d);
        let c = load_nginx(&Rd::new(&fs), "/etc/nginx/nginx.conf", Budget::new()).unwrap();
        assert!(c.b.files <= MAX_FILES && c.b.capped && !c.b.complete());
    }

    #[test]
    fn include_depth_is_capped() {
        let mut files: Vec<(String, String)> = (0..20).map(|i| (format!("/etc/nginx/d{i}.conf"), format!("include /etc/nginx/d{}.conf;", i + 1))).collect();
        files.push(("/etc/nginx/nginx.conf".into(), "include /etc/nginx/d0.conf;".into()));
        let refs: Vec<(&str, &str)> = files.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let d = tree(&refs);
        let fs = fs_of(&d);
        let c = load_nginx(&Rd::new(&fs), "/etc/nginx/nginx.conf", Budget::new()).unwrap();
        assert!(c.b.capped && c.b.files <= MAX_DEPTH + 2);
    }

    #[test]
    fn time_budget_zero_gives_no_result() {
        let d = tree(&[("/etc/nginx/nginx.conf", "server_tokens off;")]);
        let fs = fs_of(&d);
        let c = load_nginx(&Rd::new(&fs), "/etc/nginx/nginx.conf", Budget::with_ms(0));
        assert!(c.is_none_or(|c| c.b.timed_out && !c.b.complete()));
    }

    #[test]
    fn big_file_fifo_symlinks_are_not_read() {
        let d = tree(&[("/etc/nginx/nginx.conf", "include /etc/nginx/big.conf;\ninclude /etc/nginx/fifo.conf;\ninclude /etc/nginx/zero.conf;\ninclude /etc/nginx/loop.conf;\ninclude /etc/nginx/ok.conf;"), ("/etc/nginx/ok.conf", "server_tokens off;")]);
        let p = d.path().join("etc/nginx");
        // sparse 1 GiB: larger than the limit, never read
        let f = std::fs::File::create(p.join("big.conf")).unwrap();
        f.set_len(1 << 30).unwrap();
        assert!(std::process::Command::new("mkfifo").arg(p.join("fifo.conf")).status().unwrap().success());
        std::os::unix::fs::symlink("/dev/zero", p.join("zero.conf")).unwrap();
        std::os::unix::fs::symlink(p.join("loop.conf"), p.join("loop2.conf")).unwrap();
        std::os::unix::fs::symlink(p.join("loop2.conf"), p.join("loop.conf")).unwrap();
        let fs = fs_of(&d);
        let t0 = Instant::now();
        let c = load_nginx(&Rd::new(&fs), "/etc/nginx/nginx.conf", Budget::new()).unwrap();
        assert!(t0.elapsed() < Duration::from_secs(3));
        assert_eq!(names(&c.nodes), vec!["server_tokens"]);
        assert_eq!(c.b.skipped, 1, "only the big regular file is attempted; FIFO, device link and link loop are never opened");
        assert!(c.b.complete(), "skipped files do not make a missing directive untrustworthy by themselves");
    }

    #[test]
    fn remote_mounts_are_never_touched() {
        let mi = "36 35 0:32 / / rw - ext4 /dev/sda1 rw\n40 36 0:40 / /srv/nfs\\040share rw - nfs4 srv:/x rw\n41 36 0:41 / /mnt/f rw - fuse.sshfs u@h:/ rw\n42 36 0:42 / /proc rw - proc proc rw\n43 36 0:43 / /sys/fs/fuse/connections rw - fusectl fusectl rw\n";
        let r = remote_mounts(mi);
        assert_eq!(r, vec!["/srv/nfs share".to_string(), "/mnt/f".to_string()]);
        let d = tree(&[("/srv/nfs share/a/index.html", "x")]);
        let fs = fs_of(&d);
        let rd = Rd::with_remote(&fs, r);
        assert!(rd.is_remote("/srv/nfs share/a"));
        assert!(!rd.is_remote("/srv/nfs shared"));
        assert!(rd.read("/srv/nfs share/a/index.html").is_none());
        assert!(rd.list("/srv/nfs share", 10).is_empty());
        assert!(Rd::new(&fs).read("/srv/nfs share/a/index.html").is_some());
    }

    #[test]
    fn nginx_include_glob_relative_and_in_blocks() {
        let d = tree(&[
            ("/etc/nginx/nginx.conf", "http {\n include mime.types;\n include conf.d/*.conf;\n include sites-enabled/*;\n}\n"),
            ("/etc/nginx/mime.types", "types { text/html html; }"),
            ("/etc/nginx/conf.d/a.conf", "server { listen 80; }"),
            ("/etc/nginx/conf.d/readme.txt", "server { listen 99;"),
            ("/etc/nginx/sites-available/default", "server { listen 81; }"),
        ]);
        std::fs::create_dir_all(d.path().join("etc/nginx/sites-enabled")).unwrap();
        std::os::unix::fs::symlink("../sites-available/default", d.path().join("etc/nginx/sites-enabled/default")).unwrap();
        let fs = fs_of(&d);
        let c = load_nginx(&Rd::new(&fs), "/etc/nginx/nginx.conf", Budget::new()).unwrap();
        let http = &c.nodes[0];
        assert_eq!(names(&http.kids), vec!["types", "server", "server"]);
        assert_eq!(c.b.errors, 0, "readme.txt does not match *.conf");
    }

    #[test]
    fn fpm_pools_include_and_comments() {
        let d = tree(&[
            ("/etc/php/8.2/fpm/php-fpm.conf", "[global]\npid = /run/php/php8.2-fpm.pid\ninclude=/etc/php/8.2/fpm/pool.d/*.conf\n"),
            ("/etc/php/8.2/fpm/pool.d/www.conf", "[www]\n;user = root\nuser = www-data\nlisten = /run/php/php8.2-fpm.sock ; sock\nphp_admin_value[open_basedir] = \"/var/www;/tmp\"\n[second]\nuser = root\nlisten = 10.0.0.5:9000\n"),
        ]);
        let fs = fs_of(&d);
        let rd = Rd::new(&fs);
        assert_eq!(config_path(&rd, Srv::PhpFpm, None).unwrap(), "/etc/php/8.2/fpm/php-fpm.conf");
        let f = load_fpm(&rd, "/etc/php/8.2/fpm/php-fpm.conf", Budget::new()).unwrap();
        assert_eq!(f.pools.len(), 2);
        assert_eq!(f.pools[0].get("user").unwrap().v, "www-data");
        assert_eq!(f.pools[0].get("listen").unwrap().v, "/run/php/php8.2-fpm.sock");
        assert_eq!(f.pools[0].get("php_admin_value[open_basedir]").unwrap().v, "/var/www;/tmp");
        assert_eq!(f.pools[1].get("user").unwrap().v, "root");
    }

    #[test]
    fn haproxy_sections_and_comments() {
        let d = tree(&[("/etc/haproxy/haproxy.cfg", "global\n  stats socket /run/haproxy/admin.sock mode 660 level admin # x\n  log /dev/log local0\ndefaults\n  mode http\nlisten stats\n  bind *:8404\n  stats enable\n  stats auth admin:geheim\nfrontend web\n  bind :80\n"), ("/etc/haproxy/conf.d/x.cfg", "backend b\n  server a 127.0.0.1:1\n")]);
        let fs = fs_of(&d);
        let rd = Rd::new(&fs);
        let (s, _) = load_haproxy(&rd, &["/etc/haproxy/haproxy.cfg".into(), "/etc/haproxy/conf.d".into()], Budget::new()).unwrap();
        assert_eq!(s.iter().map(|x| x.kind.as_str()).collect::<Vec<_>>(), vec!["global", "defaults", "listen", "frontend", "backend"]);
        assert_eq!(s[0].lines[0].w, vec!["stats", "socket", "/run/haproxy/admin.sock", "mode", "660", "level", "admin"]);
        assert_eq!(s[2].name, "stats");
    }

    #[test]
    fn caddy_admin_declarations() {
        assert_eq!(caddy_admin(""), CaddyAdmin::Tcp(2019));
        assert_eq!(caddy_admin("example.com {\n respond \"hi\"\n}\n"), CaddyAdmin::Tcp(2019));
        assert_eq!(caddy_admin("{\n admin off\n}\nexample.com {\n}\n"), CaddyAdmin::Off);
        assert_eq!(caddy_admin("{\n # admin off\n admin 0.0.0.0:2020\n}\n"), CaddyAdmin::Tcp(2020));
        assert_eq!(caddy_admin("{\n admin unix//run/caddy.sock\n}\n"), CaddyAdmin::Unix);
        assert_eq!(caddy_admin("a.com {\n}\n{\n admin off\n}\n"), CaddyAdmin::Tcp(2019), "a global block must come first");
        assert_eq!(caddy_admin("{\"admin\":{\"listen\":\":2999\"}}"), CaddyAdmin::Tcp(2999));
        assert_eq!(caddy_admin("{\"admin\":{\"disabled\":true}}"), CaddyAdmin::Off);
    }

    #[test]
    fn process_kinds_and_options() {
        let p = |comm: &str, exe: &str, args: &[&str]| Proc { comm: comm.into(), exe: exe.into(), args: args.iter().map(|s| s.to_string()).collect(), ..Default::default() };
        assert_eq!(srv_of(&p("nginx", "/usr/sbin/nginx", &["nginx: master process /usr/sbin/nginx -c /etc/nginx/n.conf"])), Some(Srv::Nginx));
        assert_eq!(srv_of(&p("apache2", "/usr/sbin/apache2", &["/usr/sbin/apache2", "-k", "start"])), Some(Srv::Apache));
        assert_eq!(srv_of(&p("httpd", "/usr/sbin/httpd", &[])), Some(Srv::Apache));
        assert_eq!(srv_of(&p("php-fpm8.2", "/usr/sbin/php-fpm8.2", &["php-fpm: master process (/etc/php/8.2/fpm/php-fpm.conf)"])), Some(Srv::PhpFpm));
        assert_eq!(srv_of(&p("php-fpm83", "", &[])), Some(Srv::PhpFpm));
        assert_eq!(srv_of(&p("haproxy", "/usr/sbin/haproxy", &["/usr/sbin/haproxy", "-Ws", "-f", "/etc/haproxy/haproxy.cfg"])), Some(Srv::Haproxy));
        assert_eq!(srv_of(&p("caddy", "/usr/bin/caddy", &[])), Some(Srv::Caddy));
        assert_eq!(srv_of(&p("php", "/usr/bin/php", &["php", "-S"])), None);
        assert_eq!(srv_of(&p("python3", "/usr/bin/python3", &[])), None);
        let n = p("nginx", "", &["nginx: master process /usr/sbin/nginx -c /etc/nginx/n.conf -g daemon on;"]);
        assert_eq!(opt_values(&n, &["-c"]), vec!["/etc/nginx/n.conf"]);
        let h = p("haproxy", "", &["haproxy", "-f", "/a.cfg", "-f", "/b.d", "--config=/c"]);
        assert_eq!(opt_values(&h, &["-f"]), vec!["/a.cfg", "/b.d"]);
    }

    #[test]
    fn path_join_cannot_leave_the_root() {
        assert_eq!(join("/etc/nginx", "conf.d/*.conf"), "/etc/nginx/conf.d/*.conf");
        assert_eq!(join("/etc/nginx", "../../../../x"), "/x");
        assert_eq!(join("/etc/nginx", "/abs//p/./q"), "/abs/p/q");
    }
}
