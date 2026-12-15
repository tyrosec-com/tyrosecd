//! Plan B4: hardening findings of web servers (Apache, nginx, PHP-FPM): version disclosure, TRACE, directory listing,
//! open status pages, `<Directory />` opened, PHP-FPM pool as root. Category `Hardening` (never an alert), severity at most
//! medium (`web_server_status`), usually info/low. The configuration is only read (module `webconf`): no program of the
//! customer is started, no service is contacted.
//!
//! A server is judged only when it has a listener that is not loopback, or another local web server forwards to its
//! loopback port (then the loopback vhosts count). Servers in containers (`Proc::foreign`) are read through `/proc/<pid>/root`
//! but without the "image default" hints (version disclosure, TRACE). The listener based findings (open forward proxy,
//! Caddy admin API, HAProxy admin socket, weak TLS, FPM TCP) are in `svcconf::web_analyze`.

use std::collections::{BTreeSet, HashSet, VecDeque};

use tyrosd_core::rootfs::{FsRoot, Kind};

use crate::exposure::{Bound, Hit, Proc, Scope};
use crate::system::Listener;
use crate::webconf::*;
use crate::{Category, Ctx, Severity};

const DOWNLOAD_NAMES: &[&str] = &["download", "downloads", "files", "pub", "mirror", "repo", "packages", "releases", "archive", "dist"];
const SKIP_DIRS: &[&str] = &["node_modules", "icons", "vendor", ".git"];
const MAX_SAMPLE_DIRS: usize = 30;
const MAX_SAMPLE_DEPTH: usize = 2;
const SAMPLE_ENTRIES: usize = 200;
/// all folders read for listing checks of one server (hosting servers with hundreds of vhosts): the rest is not examined
const MAX_SAMPLE_TOTAL: usize = 150;

fn hit(check: &'static str, severity: Severity, title: String, path: Option<String>, detail: String) -> Hit {
    Hit { check, severity, title, path, detail }
}

fn loopback_word(a: &str) -> bool {
    let a = a.trim().trim_matches(['"', '\'']);
    a.starts_with("127.") || a.starts_with("localhost") || a.starts_with("[::1]") || a.starts_with("::1") || a.starts_with("unix:")
}

fn lower(v: &[String]) -> Vec<String> {
    v.iter().map(|a| a.to_ascii_lowercase()).collect()
}

fn download_like(dir: &str) -> bool {
    dir.split('/').any(|c| DOWNLOAD_NAMES.contains(&c.to_ascii_lowercase().as_str()))
}

// ---------------------------------------------------------------------------------------------
// Directory sampling (listing): only listing of the folder names, never file contents

/// Folders (docroot and below, depth <= 2, <= 30 folders, 200 entries each) that would be listed: enabled, entries, no index file
fn listing_dirs(rd: &Rd, root: &str, index: &HashSet<String>, enabled: &dyn Fn(&str) -> bool, left: &std::cell::Cell<usize>) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let mut q: VecDeque<(String, usize)> = VecDeque::new();
    q.push_back((root.trim_end_matches('/').to_string(), 0));
    let mut seen = 0usize;
    while let Some((d, depth)) = q.pop_front() {
        seen += 1;
        if seen > MAX_SAMPLE_DIRS || left.get() == 0 {
            break;
        }
        left.set(left.get() - 1);
        let list = rd.list(if d.is_empty() { "/" } else { &d }, SAMPLE_ENTRIES);
        if enabled(&d) {
            // the listing is cut at 200 entries: when the index file is not among them, ask for it by name (a few stat calls)
            let has_index = list.iter().any(|(n, k)| *k != Kind::Dir && index.contains(n))
                || (list.len() >= SAMPLE_ENTRIES && index.iter().take(12).any(|n| !n.contains('/') && rd.kind(&format!("{}/{n}", d.trim_end_matches('/'))) == Some(Kind::File)));
            let shown = list.iter().filter(|(n, _)| !n.starts_with('.')).count();
            if shown > 0 && !has_index {
                out.push((d.clone(), depth));
            }
        }
        if depth < MAX_SAMPLE_DEPTH {
            let mut subs: Vec<&String> = list.iter().filter(|(n, k)| *k == Kind::Dir && !n.starts_with('.') && !SKIP_DIRS.contains(&n.as_str())).map(|(n, _)| n).collect();
            subs.sort();
            for n in subs {
                q.push_back((format!("{}/{n}", d.trim_end_matches('/')), depth + 1));
            }
        }
    }
    out
}

fn listing_hit(server: &str, cands: &[(String, usize, String)], file: &str) -> Option<Hit> {
    if cands.is_empty() {
        return None;
    }
    let sev = cands.iter().map(|(d, depth, _)| if download_like(d) || *depth > 0 { Severity::Info } else { Severity::Low }).max().unwrap_or(Severity::Info);
    let mut ex: Vec<String> = cands.iter().take(5).map(|(d, _, at)| format!("{d} ({at})")).collect();
    if cands.len() > 5 {
        ex.push(format!("… {} more", cands.len() - 5));
    }
    Some(hit(
        "web_dir_listing",
        sev,
        format!("Directory listing enabled: {server}"),
        Some(file.to_string()),
        format!(
            "{server} lists the files of folders without an index file: {}.\nVisitors can browse the folder and find backups, dumps or internal files.\nFix: switch the listing off ({}) or add an index file. A public download folder can be intended – then mark the finding as wanted.",
            ex.join("; "),
            if server == "nginx" { "autoindex off;" } else { "Options -Indexes" }
        ),
    ))
}

// ---------------------------------------------------------------------------------------------
// Apache

#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum Acc {
    /// no access directive at all (open for everyone)
    Unspecified,
    /// explicit `Require all granted` / `Allow from all`
    Open,
    /// only loopback addresses
    Local,
    Restricted,
}

fn local_only(r: &str) -> bool {
    let t: Vec<&str> = r.split_whitespace().collect();
    match t.first().copied() {
        Some("local") => true,
        Some("ip") | Some("host") => t.len() > 1 && t[1..].iter().all(|a| a.starts_with("127.") || *a == "::1" || *a == "localhost"),
        _ => false,
    }
}

pub(crate) fn ap_access(kids: &[Node]) -> Acc {
    let mut requires: Vec<String> = Vec::new();
    let (mut auth, mut container, mut old) = (false, false, false);
    let (mut allow_all, mut deny_all, mut allow_other, mut allow_loop) = (false, false, false, false);
    let mut order = String::from("deny,allow");
    for k in kids {
        match (k.block, k.name.as_str()) {
            (false, "authtype") => auth = true,
            (false, "require") => requires.push(lower(&k.args).join(" ")),
            (false, "order") => order = lower(&k.args).join("").replace(' ', ""),
            (false, "allow") => {
                old = true;
                let a = lower(&k.args);
                if a.len() == 2 && a[0] == "from" && a[1] == "all" {
                    allow_all = true;
                } else {
                    allow_other = true;
                    if a.len() >= 2 && a[1..].iter().all(|x| x.starts_with("127.") || x == "::1" || x == "localhost") {
                        allow_loop = true;
                    }
                }
            }
            (false, "deny") => {
                old = true;
                let a = lower(&k.args);
                if a.len() == 2 && a[0] == "from" && a[1] == "all" {
                    deny_all = true;
                }
            }
            (true, "requireall") | (true, "requireany") | (true, "requirenone") => container = true,
            _ => {}
        }
    }
    if auth || container {
        return Acc::Restricted;
    }
    if !requires.is_empty() {
        return if requires.iter().any(|r| r == "all granted") {
            Acc::Open
        } else if requires.iter().all(|r| local_only(r)) {
            Acc::Local
        } else {
            Acc::Restricted
        };
    }
    if old {
        let open = if order.starts_with("allow,deny") { allow_all && !deny_all } else if deny_all { allow_all } else { true };
        return if open {
            Acc::Open
        } else if allow_other && allow_loop {
            Acc::Local
        } else {
            Acc::Restricted
        };
    }
    Acc::Unspecified
}

fn merge_options(cur: &mut BTreeSet<String>, args: &[String]) {
    let a = lower(args);
    if a.iter().any(|x| !x.starts_with('+') && !x.starts_with('-')) {
        cur.clear();
    }
    for x in a {
        let (add, n) = match x.chars().next() {
            Some('-') => (false, x[1..].to_string()),
            Some('+') => (true, x[1..].to_string()),
            _ => (true, x.clone()),
        };
        if n == "none" {
            continue;
        }
        let names: Vec<String> = if n == "all" { ["indexes", "followsymlinks", "execcgi", "includes", "symlinksifownermatch"].iter().map(|s| s.to_string()).collect() } else { vec![n] };
        for m in names {
            if add {
                cur.insert(m);
            } else {
                cur.remove(&m);
            }
        }
    }
}

fn dir_pattern(n: &Node) -> Option<String> {
    if n.arg(0) == "~" || n.args.is_empty() {
        return None;
    }
    let p = n.arg(0).trim_end_matches('/');
    Some(if p.is_empty() { "/".to_string() } else { p.to_string() })
}

fn dir_matches(pat: &str, d: &str) -> bool {
    if pat == "/" {
        return true;
    }
    let d = d.trim_end_matches('/');
    if pat.contains(['*', '?']) {
        let mut cur = String::new();
        for c in d.split('/').filter(|c| !c.is_empty()) {
            cur.push('/');
            cur.push_str(c);
            if wild(pat.as_bytes(), cur.as_bytes()) {
                return true;
            }
        }
        return false;
    }
    d == pat || d.starts_with(&format!("{pat}/"))
}

struct Sc<'a> {
    /// directives of the main server followed by those of the vhost (the last wins)
    direct: Vec<&'a Node>,
    /// `<Directory>` sections of the main server followed by those of the vhost
    dirs: Vec<&'a Node>,
    loopback: bool,
}

impl<'a> Sc<'a> {
    fn last(&self, name: &str) -> Option<&'a Node> {
        self.direct.iter().rev().copied().find(|n| n.name == name)
    }
    /// `Options` and `AllowOverride` for a folder: the matching sections from short to long pattern
    fn sections(&self, d: &str) -> Vec<&'a Node> {
        let mut v: Vec<(usize, usize, &'a Node)> = self.dirs.iter().enumerate().filter_map(|(i, n)| dir_pattern(n).filter(|p| dir_matches(p, d)).map(|p| (p.matches('/').count() + usize::from(p != "/"), i, *n))).collect();
        v.sort_by_key(|(c, i, _)| (*c, *i));
        v.into_iter().map(|(_, _, n)| n).collect()
    }
    /// effective options of a folder and the place of the last directive that turned `Indexes` on
    fn options(&self, d: &str) -> (BTreeSet<String>, Option<&'a Node>) {
        let mut cur = BTreeSet::new();
        let mut at = None;
        let mut step = |n: &'a Node, cur: &mut BTreeSet<String>| {
            let before = cur.contains("indexes");
            merge_options(cur, &n.args);
            if !before && cur.contains("indexes") {
                at = Some(n);
            }
        };
        for n in self.direct.iter().filter(|n| n.name == "options") {
            step(n, &mut cur);
        }
        for s in self.sections(d) {
            for n in s.kids.iter().filter(|n| !n.block && n.name == "options") {
                step(n, &mut cur);
            }
        }
        (cur, at)
    }
    fn allow_override(&self, d: &str) -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        for s in self.sections(d) {
            if let Some(n) = s.kids.iter().rev().find(|n| !n.block && n.name == "allowoverride") {
                v = lower(&n.args);
            }
        }
        v
    }
}

fn ap_scopes(eff: &[Node]) -> Vec<Sc<'_>> {
    let gd: Vec<&Node> = eff.iter().filter(|n| !n.block).collect();
    let gdirs: Vec<&Node> = eff.iter().filter(|n| n.block && n.name == "directory").collect();
    let mut v = vec![Sc { direct: gd.clone(), dirs: gdirs.clone(), loopback: false }];
    for vh in eff.iter().filter(|n| n.block && n.name == "virtualhost") {
        let mut d = gd.clone();
        d.extend(vh.kids.iter().filter(|n| !n.block));
        let mut dirs = gdirs.clone();
        dirs.extend(vh.kids.iter().filter(|n| n.block && n.name == "directory"));
        let loopback = !vh.args.is_empty() && vh.args.iter().all(|a| loopback_word(a));
        v.push(Sc { direct: d, dirs, loopback });
    }
    v
}

pub struct Face {
    /// the server has a listener that is not loopback
    pub public: bool,
    /// another local web server forwards to a loopback port of this server
    pub proxied: bool,
    /// the forwarding server answers `/server-status` itself (return/deny)
    pub front_blocks_status: bool,
    pub foreign: bool,
}

/// `.htaccess` in the folder (or above it up to the root) removes `Indexes` – only when `AllowOverride` allows `Options`
fn htaccess_off(rd: &Rd, sc: &Sc, root: &str, d: &str) -> bool {
    let ao = sc.allow_override(d);
    if !ao.iter().any(|a| a == "all" || a == "options" || a.starts_with("options=")) {
        return false;
    }
    let mut cur = d.to_string();
    let mut reads = 0;
    loop {
        if reads >= 4 {
            return false;
        }
        reads += 1;
        if let Some(t) = rd.read(&format!("{cur}/.htaccess")) {
            let mut set = BTreeSet::from(["indexes".to_string()]);
            for l in t.lines().take(2000) {
                let l = l.trim();
                if l.len() > 8 && l[..7].eq_ignore_ascii_case("options") && l.as_bytes()[7].is_ascii_whitespace() {
                    merge_options(&mut set, &l[8..].split_whitespace().map(str::to_string).collect::<Vec<_>>());
                }
            }
            if !set.contains("indexes") {
                return true;
            }
        }
        if cur == root || !cur.starts_with(root) || cur.len() <= root.len() {
            return false;
        }
        cur = dirname(&cur);
    }
}

pub fn apache_hits(rd: &Rd, c: &Conf, face: &Face) -> Vec<Hit> {
    let mut out = Vec::new();
    if c.b.timed_out {
        return out;
    }
    let loaded = loaded_modules(&c.nodes);
    let eff = apache_effective(&c.nodes, &loaded);
    let abs_ok = c.b.complete();
    let top_direct: Vec<&Node> = eff.iter().filter(|n| !n.block).collect();
    let last = |name: &str| top_direct.iter().rev().copied().find(|n| n.name == name);
    let file = c.main.clone();

    // --- version disclosure (info, no deduction, no task)
    if !face.foreign {
        let tok = last("servertokens");
        let sig = last("serversignature");
        let tok_v = tok.map(|n| n.arg(0).to_ascii_lowercase());
        let tok_bad = match &tok_v {
            Some(v) => !matches!(v.as_str(), "prod" | "productonly"),
            None => abs_ok,
        };
        let sig_bad = sig.is_some_and(|n| matches!(n.arg(0).to_ascii_lowercase().as_str(), "on" | "email"));
        if tok_bad || sig_bad {
            let at = tok.or(sig).map(|n| (n.file.clone(), n.at())).unwrap_or((file.clone(), file.clone()));
            out.push(hit(
                "web_server_tokens",
                Severity::Info,
                "Web server announces its version: Apache".into(),
                Some(at.0),
                format!(
                    "Apache sends its version in the Server header{} (ServerTokens {}{}; {}).\nThis helps attackers to pick matching exploits; it is not a vulnerability itself.\nFix: ServerTokens Prod and ServerSignature Off. Behind a CDN or proxy that replaces the header the setting may not be visible.",
                    if sig_bad { " and on error pages" } else { "" },
                    tok_v.as_deref().unwrap_or("not set, default Full"),
                    if sig_bad { ", ServerSignature On" } else { "" },
                    tok.map(|n| n.at()).unwrap_or_else(|| "main configuration".into())
                ),
            ));
        }
        // --- TRACE
        let tr = last("traceenable");
        let tv = tr.map(|n| n.arg(0).to_ascii_lowercase());
        let bad = match &tv {
            Some(v) => matches!(v.as_str(), "on" | "extended"),
            None => abs_ok,
        };
        if bad {
            out.push(hit(
                "web_trace_enabled",
                Severity::Info,
                "HTTP TRACE method enabled: Apache".into(),
                Some(tr.map(|n| n.file.clone()).unwrap_or(file.clone())),
                format!(
                    "TraceEnable is {} (the Apache default is On).\nTRACE echoes requests back and is only useful for debugging. Fix: TraceEnable Off.",
                    tv.as_deref().unwrap_or("not set")
                ),
            ));
        }
    }

    // --- <Directory /> opened
    for d in eff.iter().filter(|n| n.block && n.name == "directory" && n.arg(0) == "/") {
        let acc = ap_access(&d.kids);
        let ao = d.last("allowoverride").map(|n| lower(&n.args)).unwrap_or_default();
        if acc == Acc::Open || (acc == Acc::Unspecified && ao.iter().any(|a| a == "all")) {
            out.push(hit(
                "web_fs_root_open",
                Severity::Low,
                "Apache allows access to the whole file system: <Directory />".into(),
                Some(d.file.clone()),
                format!("The section <Directory /> at {} is not closed ('Require all denied' is the recommended setting).\nA mistake in an Alias or a symbolic link then exposes any file the web server user can read.\nFix: <Directory /> with 'Require all denied' and open only the web folders.", d.at()),
            ));
            break;
        }
    }

    let scopes = ap_scopes(&eff);
    // folders that carry a listing + status pages, per scope (the main server first)
    let mut index: HashSet<String> = ["index.html".to_string()].into_iter().collect();
    walk(&c.nodes, &mut |n| {
        if !n.block && n.name == "directoryindex" {
            index.extend(n.args.iter().cloned());
        }
    });
    let root_default = {
        let r = last("serverroot").map(|n| n.arg(0).to_string());
        r.unwrap_or_else(|| c.main.strip_suffix("/conf/httpd.conf").map(str::to_string).unwrap_or_else(|| dirname(&c.main)))
    };
    let mut cands: Vec<(String, usize, String)> = Vec::new();
    let sample_left = std::cell::Cell::new(MAX_SAMPLE_TOTAL);
    let mut seen_roots: HashSet<String> = HashSet::new();
    let autoindex = loaded.contains("autoindex_module");
    let mut checked_dirs = 0usize;
    for sc in &scopes {
        if sc.loopback && !face.proxied {
            continue;
        }
        let Some(dr) = sc.last("documentroot") else { continue };
        let raw = dr.arg(0);
        if raw.contains('$') || raw.is_empty() || !autoindex {
            continue;
        }
        let root = join(&root_default, raw);
        if !seen_roots.insert(root.clone()) || checked_dirs >= 60 {
            continue;
        }
        let any_deeper = sc.dirs.iter().any(|d| dir_pattern(d).is_some_and(|p| p.starts_with(&format!("{root}/"))));
        let (ro, _) = sc.options(&root);
        if !ro.contains("indexes") && !any_deeper {
            continue;
        }
        let enabled = |d: &str| {
            let (o, _) = sc.options(d);
            o.contains("indexes") && !htaccess_off(rd, sc, &root, d)
        };
        for (d, depth) in listing_dirs(rd, &root, &index, &enabled, &sample_left) {
            checked_dirs += 1;
            let at = sc.options(&d).1.map(|n| n.at()).unwrap_or_else(|| "Options Indexes".into());
            cands.push((d, depth, format!("Options Indexes at {at}")));
        }
    }
    let lf = cands.first().and_then(|_| scopes.iter().flat_map(|s| s.dirs.iter()).find(|d| d.kids.iter().any(|k| k.name == "options")).map(|d| d.file.clone())).unwrap_or(file.clone());
    out.extend(listing_hit("Apache", &cands, &lf));

    // --- status pages
    if loaded.contains("status_module") || loaded.contains("info_module") {
        let has_remoteip = {
            let mut f = false;
            walk(&eff, &mut |n| {
                if !n.block && matches!(n.name.as_str(), "remoteipheader" | "remoteipinternalproxy" | "remoteiptrustedproxy") {
                    f = true;
                }
            });
            f
        };
        // (section, inside a loopback only vhost)
        let mut secs: Vec<(&Node, bool)> = Vec::new();
        fn collect<'a>(nodes: &'a [Node], lb: bool, out: &mut Vec<(&'a Node, bool)>) {
            for n in nodes {
                if n.block {
                    let lb2 = lb || (n.name == "virtualhost" && !n.args.is_empty() && n.args.iter().all(|a| loopback_word(a)));
                    if n.kids.iter().any(|k| !k.block && k.name == "sethandler" && matches!(k.arg(0).to_ascii_lowercase().as_str(), "server-status" | "server-info")) {
                        out.push((n, lb2));
                    }
                    collect(&n.kids, lb2, out);
                }
            }
        }
        collect(&eff, false, &mut secs);
        for (s, lb) in secs {
            if lb && !face.proxied {
                continue;
            }
            let handler = s.kids.iter().find(|k| k.name == "sethandler").map(|k| k.arg(0).to_ascii_lowercase()).unwrap_or_default();
            let loaded_ok = if handler == "server-status" { loaded.contains("status_module") } else { loaded.contains("info_module") };
            if !loaded_ok {
                continue;
            }
            let acc = ap_access(&s.kids);
            let behind = acc == Acc::Local && face.proxied && !has_remoteip && !face.front_blocks_status;
            let what = if handler == "server-status" { "server-status" } else { "server-info" };
            if matches!(acc, Acc::Open | Acc::Unspecified) {
                out.push(hit(
                    "web_server_status",
                    Severity::Medium,
                    format!("Status page open: Apache {what}"),
                    Some(s.file.clone()),
                    format!("The {what} page ({} {}, {}) is not restricted: it shows requested URLs, client addresses and the server configuration.\nFix: 'Require local' (or a trusted address range) inside the section, or remove the handler.", s.name, s.args.join(" "), s.at()),
                ));
            } else if behind {
                out.push(hit(
                    "web_server_status",
                    Severity::Medium,
                    format!("Status page open through the proxy: Apache {what}"),
                    Some(s.file.clone()),
                    format!("The {what} page ({}) only allows local addresses, but a web server on this host forwards requests to this Apache (all of them arrive from localhost) and Apache does not evaluate the real client address (no RemoteIPHeader).\nFix: block '/{what}' in the front web server (location = /{what} {{ return 404; }}) or configure mod_remoteip.", s.at()),
                ));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// nginx

fn ng_loopback_listens(server: &Node) -> bool {
    let l: Vec<&Node> = server.kids.iter().filter(|k| !k.block && k.name == "listen").collect();
    !l.is_empty() && l.iter().all(|k| loopback_word(k.arg(0)))
}

fn ng_last<'a>(chain: &[&'a Node], name: &str) -> Option<&'a Node> {
    chain.iter().rev().find_map(|n| n.kids.iter().rev().find(|k| !k.block && k.name == name))
}

fn ng_walk<'a>(nodes: &'a [Node], chain: &mut Vec<&'a Node>, f: &mut dyn FnMut(&[&'a Node], &'a Node)) {
    for n in nodes {
        f(chain, n);
        if n.block {
            chain.push(n);
            ng_walk(&n.kids, chain, f);
            chain.pop();
        }
    }
}

fn ng_protected(chain: &[&Node]) -> bool {
    chain.iter().any(|n| {
        n.kids.iter().any(|k| {
            !k.block
                && match k.name.as_str() {
                    "allow" => k.arg(0) != "all",
                    "deny" => k.arg(0) == "all",
                    "auth_basic" | "auth_request" => k.arg(0) != "off",
                    _ => false,
                }
        })
    })
}

/// directory that a location serves (`root` + uri or `alias`); `None` = cannot be resolved (variables, regex location)
fn ng_dir(chain: &[&Node]) -> Option<String> {
    let loc = chain.iter().rev().find(|n| n.name == "location");
    let mut uri = "/".to_string();
    if let Some(l) = loc {
        let (m, u) = match l.args.len() {
            1 => ("", l.arg(0)),
            _ => (l.arg(0), l.arg(1)),
        };
        if m == "~" || m == "~*" || m == "=" || u.contains('$') {
            return None;
        }
        uri = u.to_string();
    }
    if let Some(l) = loc {
        if let Some(a) = l.kids.iter().rev().find(|k| !k.block && k.name == "alias") {
            let p = a.arg(0);
            return (!p.contains('$') && p.starts_with('/')).then(|| p.to_string());
        }
    }
    let root = ng_last(chain, "root")?.arg(0).to_string();
    if root.contains('$') || !root.starts_with('/') {
        return None;
    }
    Some(join(&root, uri.trim_start_matches('/')))
}

pub fn nginx_hits(rd: &Rd, c: &Conf, face: &Face) -> Vec<Hit> {
    let mut out = Vec::new();
    if c.b.timed_out {
        return out;
    }
    let abs_ok = c.b.complete();
    let https: Vec<&Node> = c.nodes.iter().filter(|n| n.block && n.name == "http").collect();
    let mut servers: Vec<(Vec<&Node>, &Node)> = Vec::new();
    for h in &https {
        for s in h.kids.iter().filter(|k| k.block && k.name == "server") {
            servers.push((vec![*h], s));
        }
    }
    // active servers: loopback only servers count only when another server forwards to them
    let active: Vec<&(Vec<&Node>, &Node)> = servers.iter().filter(|(_, s)| face.proxied || !ng_loopback_listens(s)).collect();

    // --- version disclosure
    if !face.foreign && !https.is_empty() {
        let http_tok = https.iter().rev().find_map(|h| h.kids.iter().rev().find(|k| !k.block && k.name == "server_tokens"));
        let off = |n: Option<&Node>| n.is_some_and(|n| n.arg(0) == "off");
        let all_servers_off = !active.is_empty() && active.iter().all(|(_, s)| off(s.kids.iter().rev().find(|k| !k.block && k.name == "server_tokens")));
        if !off(http_tok) && !all_servers_off && (http_tok.is_some() || abs_ok) {
            out.push(hit(
                "web_server_tokens",
                Severity::Info,
                "Web server announces its version: nginx".into(),
                Some(http_tok.map(|n| n.file.clone()).unwrap_or(c.main.clone())),
                format!(
                    "nginx sends its version in the Server header and on error pages (server_tokens {}).\nThis helps attackers to pick matching exploits; it is not a vulnerability itself.\nFix: server_tokens off; in the http block. Behind a CDN or proxy that replaces the header the setting may not be visible.",
                    http_tok.map(|n| format!("{} at {}", n.arg(0), n.at())).unwrap_or_else(|| "not set, default on".into())
                ),
            ));
        }
    }

    // --- stub_status and autoindex, per active server
    let mut cands: Vec<(String, usize, String)> = Vec::new();
    let sample_left = std::cell::Cell::new(MAX_SAMPLE_TOTAL);
    let mut lf: Option<String> = None;
    let mut seen_dirs: HashSet<String> = HashSet::new();
    for (pre, s) in &active {
        let mut chain: Vec<&Node> = pre.clone();
        chain.push(s);
        let mut inner: Vec<&Node> = chain.clone();
        let mut local: Vec<(Vec<&Node>, &Node)> = Vec::new();
        ng_walk(&s.kids, &mut inner, &mut |ch, n| {
            if !n.block && (n.name == "stub_status" || (n.name == "autoindex" && n.arg(0) == "on")) {
                local.push((ch.to_vec(), n));
            }
        });
        // the directives directly in the server/http block (autoindex at server level)
        for n in s.kids.iter().filter(|k| !k.block && (k.name == "stub_status" || (k.name == "autoindex" && k.arg(0) == "on"))) {
            local.push((chain.clone(), n));
        }
        for (ch, n) in local {
            if n.name == "stub_status" {
                if ng_protected(&ch) {
                    continue;
                }
                out.push(hit(
                    "web_server_status",
                    Severity::Low,
                    "Status page open: nginx stub_status".into(),
                    Some(n.file.clone()),
                    format!("The nginx status page (stub_status at {}) is not restricted by 'allow'/'deny' or a password: it shows connection counters to anyone who can reach it.\nFix: allow 127.0.0.1; deny all; inside the location.", n.at()),
                ));
            } else {
                // `autoindex on` effective at this place: the folder is root + location
                let Some(dir) = ng_dir(&ch) else { continue };
                if !seen_dirs.insert(dir.clone()) {
                    continue;
                }
                let index: HashSet<String> = match ng_last(&ch, "index") {
                    Some(i) => i.args.iter().cloned().collect(),
                    None => ["index.html".to_string()].into_iter().collect(),
                };
                for (d, depth) in listing_dirs(rd, &dir, &index, &|_| true, &sample_left) {
                    cands.push((d, depth, format!("autoindex on at {}", n.at())));
                }
                if lf.is_none() {
                    lf = Some(n.file.clone());
                }
            }
        }
    }
    out.extend(listing_hit("nginx", &cands, &lf.unwrap_or(c.main.clone())));
    // stub_status duplicates (several servers include the same file): one finding per place
    out.dedup_by(|a, b| a.check == b.check && a.path == b.path && a.detail == b.detail);
    out
}

/// Does the web server answer `/server-status` itself (a `location` with return/deny)?
pub fn nginx_blocks_status(c: &Conf) -> bool {
    let mut f = false;
    walk(&c.nodes, &mut |n| {
        if n.block && n.name == "location" && n.args.iter().any(|a| a.contains("server-status")) && n.kids.iter().any(|k| !k.block && (k.name == "return" || (k.name == "deny" && k.arg(0) == "all"))) {
            f = true;
        }
    });
    f
}

// ---------------------------------------------------------------------------------------------
// PHP-FPM

pub fn fpm_hits(f: &Fpm, master_uid: u32) -> Vec<Hit> {
    let mut out = Vec::new();
    if f.b.timed_out || master_uid != 0 {
        // only a master that runs as root can start a pool as root
        return out;
    }
    for p in &f.pools {
        let Some(u) = p.get("user") else { continue };
        let v = u.v.trim().trim_matches('"');
        if v == "root" || v == "0" {
            out.push(hit(
                "php_fpm_pool_root",
                Severity::Low,
                format!("PHP-FPM pool runs as root: {}", crate::rootfs::cap_name(&p.name, 40)),
                Some(u.file.clone()),
                format!(
                    "The pool [{}] runs its PHP processes as root (setting at {}:{}; only possible with 'php-fpm -R').\nA vulnerability in any PHP application of this pool then gives an attacker full control of the server.\nFix: a dedicated user and group for the pool (user = www-data) and remove -R.",
                    crate::rootfs::cap_name(&p.name, 40),
                    u.file,
                    u.line
                ),
            ));
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Analysis of the listeners + processes

fn proc_fs(p: &Proc) -> Option<FsRoot> {
    if p.foreign {
        FsRoot::contained(&format!("/proc/{}/root", p.pid)).ok()
    } else {
        Some(FsRoot::host(""))
    }
}

fn prefix_hits(h: &mut [Hit], pre: &str) {
    if pre.is_empty() {
        return;
    }
    for x in h.iter_mut() {
        if let Some(p) = &mut x.path {
            if p.starts_with('/') {
                *p = format!("{pre}{p}");
            }
        }
    }
}

/// Ports to which other web servers of the host forward (reverse proxy to a local port)
fn proxy_ports(host: &FsRoot) -> HashSet<u16> {
    crate::exposure::web_conf_files(host).iter().flat_map(|(_, t)| crate::exposure::proxies_in(t)).map(|p| p.port).collect()
}

pub struct Run {
    pub hits: Vec<Hit>,
    pub stats: Vec<(&'static str, usize)>,
}

fn note(stats: &mut Vec<(&'static str, usize)>, k: &'static str, add: usize) {
    match stats.iter_mut().find(|(n, _)| *n == k) {
        Some(e) => e.1 += add,
        None => stats.push((k, add)),
    }
}

fn account(stats: &mut Vec<(&'static str, usize)>, b: &Budget) {
    note(stats, "webconf_servers", 1);
    if b.errors > 0 {
        note(stats, "webconf_parse_error", b.errors);
    }
    if b.timed_out {
        note(stats, "webconf_timeout", 1);
    }
}

/// Loopback ports to which an nginx configuration forwards (`proxy_pass http://127.0.0.1:8080`, also through `upstream`)
pub fn nginx_proxy_ports(c: &Conf) -> HashSet<u16> {
    fn port_of(addr: &str, default: u16) -> Option<u16> {
        let a = addr.trim_start_matches("http://").trim_start_matches("https://");
        let a = a.split('/').next().unwrap_or(a);
        if !loopback_word(a) {
            return None;
        }
        match a.rsplit_once(':') {
            Some((h, p)) if !h.ends_with(':') || h.starts_with('[') => p.parse().ok().or(Some(default)),
            _ => Some(default),
        }
    }
    let mut ups: std::collections::HashMap<String, Vec<u16>> = Default::default();
    walk(&c.nodes, &mut |n| {
        if n.block && n.name == "upstream" {
            let ports: Vec<u16> = n.kids.iter().filter(|k| !k.block && k.name == "server").filter_map(|k| port_of(k.arg(0), 80)).collect();
            ups.insert(n.arg(0).to_string(), ports);
        }
    });
    let mut out = HashSet::new();
    walk(&c.nodes, &mut |n| {
        if !n.block && n.name == "proxy_pass" {
            let t = n.arg(0);
            let https = t.starts_with("https://");
            if let Some(p) = port_of(t, if https { 443 } else { 80 }) {
                out.insert(p);
            } else {
                let name = t.trim_start_matches("http://").trim_start_matches("https://").split('/').next().unwrap_or("");
                if let Some(v) = ups.get(name) {
                    out.extend(v.iter().copied());
                }
            }
        }
    });
    out
}

struct Instance<'a> {
    srv: Srv,
    foreign: bool,
    group: Vec<&'a Bound>,
    fs: FsRoot,
    conf: Option<Conf>,
    public: bool,
}

/// Pure analysis: listeners (`bounds`) and processes (`procs`: host web servers and PHP-FPM masters) with the configuration
/// they see (`fs_of`). `host` is the file system of the host (proxy detection).
pub fn analyze(bounds: &[Bound], procs: &[Proc], host: &FsRoot, fs_of: &dyn Fn(&Proc) -> Option<FsRoot>) -> Run {
    let mut run = Run { hits: Vec::new(), stats: Vec::new() };
    let mut pports = proxy_ports(host);
    // phase 1: read the configuration of every web server instance with a listener
    let mut insts: Vec<Instance> = Vec::new();
    for srv in [Srv::Nginx, Srv::Apache] {
        for (foreign, group) in instances(bounds, srv) {
            let Some(rep) = group.first() else { continue };
            let Some(fs) = fs_of(&rep.proc) else { continue };
            let public = group.iter().any(|b| b.scope != Scope::Loopback);
            let rd = Rd::for_proc(&fs, foreign.then_some(rep.proc.pid));
            let Some(main) = main_conf(&rd, srv, procs, &group, foreign) else {
                note(&mut run.stats, "webconf_missing", 1);
                continue;
            };
            let conf = if srv == Srv::Nginx { load_nginx(&rd, &main, Budget::new()) } else { load_apache(&rd, &main, Budget::new()) };
            if conf.is_none() {
                note(&mut run.stats, "webconf_parse_error", 1);
            }
            if let (Some(c), Srv::Nginx, false) = (&conf, srv, foreign) {
                if !c.b.timed_out {
                    pports.extend(nginx_proxy_ports(c));
                }
            }
            drop(rd);
            insts.push(Instance { srv, foreign, group, fs, conf, public });
        }
    }
    let front_blocks = insts.iter().any(|i| i.srv == Srv::Nginx && !i.foreign && i.conf.as_ref().is_some_and(|c| !c.b.timed_out && nginx_blocks_status(c)));
    // phase 2: judge
    for i in &insts {
        let Some(conf) = &i.conf else { continue };
        let loop_ports: Vec<u16> = i.group.iter().filter(|b| b.scope == Scope::Loopback).flat_map(|b| [b.port, b.inner_port]).collect();
        let proxied = !i.foreign && loop_ports.iter().any(|p| pports.contains(p));
        if !i.public && !proxied {
            continue;
        }
        let rep = i.group[0];
        let rd = Rd::for_proc(&i.fs, i.foreign.then_some(rep.proc.pid));
        account(&mut run.stats, &conf.b);
        let face = Face { public: i.public, proxied, front_blocks_status: front_blocks, foreign: i.foreign };
        let mut h = if i.srv == Srv::Nginx { nginx_hits(&rd, conf, &face) } else { apache_hits(&rd, conf, &face) };
        if i.foreign {
            for x in h.iter_mut() {
                x.title = format!("{} [Container PID {}]", x.title, rep.proc.pid);
            }
        }
        run.hits.extend(h);
    }
    // PHP-FPM masters of the host (Unix sockets too: no TCP listener needed)
    let mut seen_main: HashSet<String> = HashSet::new();
    let fpm: Vec<&Proc> = procs.iter().filter(|p| srv_of(p) == Some(Srv::PhpFpm) && !p.foreign).collect();
    if let Some(first) = fpm.first() {
        if let Some(fs) = fs_of(first) {
            let rd = Rd::for_proc(&fs, None);
            for p in fpm.iter().take(20) {
                let Some(main) = config_path(&rd, Srv::PhpFpm, Some(p)) else {
                    note(&mut run.stats, "webconf_missing", 1);
                    continue;
                };
                if !seen_main.insert(main.clone()) {
                    continue;
                }
                let Some(f) = load_fpm(&rd, &main, Budget::new()) else { continue };
                account(&mut run.stats, &f.b);
                run.hits.extend(fpm_hits(&f, p.uid));
            }
        }
    }
    let (h, st) = crate::svcconf::web_analyze(bounds, procs, fs_of);
    run.hits.extend(h);
    for (k, v) in st {
        note(&mut run.stats, k, v);
    }
    run
}

/// Offline check of a mounted system (`--sysroot`): there are no listeners, so every web server whose configuration is
/// found counts as active; vhosts and servers that only listen on loopback still stay out of the per-vhost findings.
pub fn analyze_offline(root: &FsRoot, prefix: &str) -> Run {
    let mut run = Run { hits: Vec::new(), stats: Vec::new() };
    let rd = Rd::new(root);
    let ports = proxy_ports(root);
    let _ = ports;
    for srv in [Srv::Nginx, Srv::Apache] {
        let Some(main) = config_path(&rd, srv, None) else {
            continue;
        };
        let conf = if srv == Srv::Nginx { load_nginx(&rd, &main, Budget::new()) } else { load_apache(&rd, &main, Budget::new()) };
        let Some(conf) = conf else {
            note(&mut run.stats, "webconf_parse_error", 1);
            continue;
        };
        account(&mut run.stats, &conf.b);
        let face = Face { public: true, proxied: false, front_blocks_status: false, foreign: false };
        let mut h = if srv == Srv::Nginx { nginx_hits(&rd, &conf, &face) } else { apache_hits(&rd, &conf, &face) };
        prefix_hits(&mut h, prefix);
        run.hits.extend(h);
    }
    for main in fpm_candidates(&rd).into_iter().take(10) {
        if let Some(f) = load_fpm(&rd, &main, Budget::new()) {
            account(&mut run.stats, &f.b);
            // a mounted system: the master is assumed to run as root (default)
            let mut h = fpm_hits(&f, 0);
            prefix_hits(&mut h, prefix);
            run.hits.extend(h);
        }
    }
    run
}

// ---------------------------------------------------------------------------------------------
// Entry points

/// Web servers and PHP-FPM masters of this host (process list of `/proc`, not inside containers)
fn host_procs() -> (Vec<Proc>, bool) {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let own_ns = std::fs::read_link("/proc/self/ns/mnt").ok();
    let mut out = Vec::new();
    let mut docker_proxy = false;
    let Ok(rd) = std::fs::read_dir("/proc") else { return (out, false) };
    for e in rd.flatten().take(100_000) {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<i32>() else { continue };
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default().trim().to_string();
        docker_proxy |= comm == "docker-proxy";
        let interesting = comm.starts_with("php-fpm") || (comm.starts_with("php") && comm.ends_with("-fpm")) || matches!(comm.as_str(), "nginx" | "apache2" | "httpd" | "caddy" | "haproxy" | "openresty" | "angie") || comm.starts_with("httpd.");
        if !interesting {
            continue;
        }
        let ns = std::fs::read_link(format!("/proc/{pid}/ns/mnt")).ok();
        if matches!((&ns, &own_ns), (Some(a), Some(b)) if a != b) {
            continue;
        }
        let mut buf = Vec::new();
        let _ = std::fs::File::open(format!("/proc/{pid}/cmdline")).and_then(|f| f.take(8192).read_to_end(&mut buf));
        let args = buf.split(|b| *b == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).chars().take(1024).collect()).collect();
        out.push(Proc {
            pid,
            comm,
            exe: tyrosd_core::procinfo::exe(pid).unwrap_or_default(),
            args,
            uid: std::fs::metadata(format!("/proc/{pid}")).map(|m| m.uid()).unwrap_or(0),
            ..Default::default()
        });
        if out.len() >= 400 {
            break;
        }
    }
    (out, docker_proxy)
}

/// Live check with the listeners the caller already has
pub fn check(ctx: &mut Ctx, ls: &[Listener], owners: &std::collections::HashMap<u64, (i32, String)>) {
    let procs = host_procs().0;
    let bounds = crate::exposure::collect(ls, owners);
    let host = FsRoot::host("");
    let run = analyze(&bounds, &procs, &host, &proc_fs);
    finish(ctx, run);
}

/// Called by `lib.rs`: running system (own listener scan, only when a web server process exists) or mounted system (`--sysroot`)
pub fn check_all(ctx: &mut Ctx) {
    let t0 = std::time::Instant::now();
    check_all_inner(ctx);
    ctx.stat("webhard_ms", t0.elapsed().as_millis() as u64);
}

fn check_all_inner(ctx: &mut Ctx) {
    if ctx.cfg.sysroot == "/" {
        let (procs, has_docker_proxy) = host_procs();
        // nothing to do without a web server, PHP-FPM or proxy process on the host; containers show up as docker-proxy listeners
        if procs.is_empty() && !has_docker_proxy {
            return;
        }
        let ls = crate::system::listeners();
        let owners = crate::system::socket_owners();
        let bounds = crate::exposure::collect(&ls, &owners);
        let host = FsRoot::host("");
        let run = analyze(&bounds, &procs, &host, &proc_fs);
        finish(ctx, run);
    } else {
        let root = FsRoot::host(&ctx.cfg.sysroot);
        let run = analyze_offline(&root, ctx.cfg.sysroot.trim_end_matches('/'));
        finish(ctx, run);
    }
}

fn finish(ctx: &mut Ctx, run: Run) {
    let mut hits = run.hits;
    hits.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.title.cmp(&b.title)));
    for h in hits {
        // the listener based findings keep the category the central server expects: weak settings are hardening
        let cat = if matches!(h.check, "service_no_auth" | "service_open_abuse") { Category::Exposure } else { Category::Hardening };
        ctx.add(h.severity, cat, h.check, h.title, h.path, Some(h.detail));
    }
    for (k, v) in run.stats {
        ctx.stat(k, v);
    }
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
    fn proc(comm: &str, args: &[&str], uid: u32) -> Proc {
        Proc { pid: 77, comm: comm.into(), exe: format!("/usr/sbin/{comm}"), args: args.iter().map(|s| s.to_string()).collect(), uid, ..Default::default() }
    }
    fn bound(p: &Proc, addr: &str, port: u16, scope: Scope) -> Bound {
        Bound { proc: p.clone(), addr: addr.into(), port, inner_port: port, scope }
    }
    fn run_with(d: &tempfile::TempDir, bounds: Vec<Bound>, procs: Vec<Proc>) -> Vec<Hit> {
        let root = d.path().to_string_lossy().into_owned();
        let host = FsRoot::host(&root);
        analyze(&bounds, &procs, &host, &|_| Some(FsRoot::host(&root))).hits
    }
    fn apache_pub(d: &tempfile::TempDir) -> Vec<Hit> {
        let a = proc("apache2", &["/usr/sbin/apache2", "-k", "start"], 0);
        run_with(d, vec![bound(&a, "0.0.0.0", 80, Scope::Public)], vec![a])
    }
    fn nginx_pub(d: &tempfile::TempDir) -> Vec<Hit> {
        let n = proc("nginx", &["nginx: master process /usr/sbin/nginx -g daemon on; master_process on;"], 0);
        run_with(d, vec![bound(&n, "0.0.0.0", 80, Scope::Public)], vec![n])
    }
    fn checks(h: &[Hit]) -> Vec<(&'static str, Severity)> {
        let mut v: Vec<_> = h.iter().map(|x| (x.check, x.severity)).collect();
        v.sort();
        v
    }

    const DEB_CONF: &str = "DefaultRuntimeDir ${APACHE_RUN_DIR}\nTimeout 300\nIncludeOptional mods-enabled/*.load\nIncludeOptional mods-enabled/*.conf\nInclude ports.conf\n<Directory />\n\tOptions FollowSymLinks\n\tAllowOverride None\n\tRequire all denied\n</Directory>\n<Directory /usr/share>\n\tAllowOverride None\n\tRequire all granted\n</Directory>\n<Directory /var/www/>\n\tOptions Indexes FollowSymLinks\n\tAllowOverride None\n\tRequire all granted\n</Directory>\nAccessFileName .htaccess\n<FilesMatch \"^\\.ht\">\n\tRequire all denied\n</FilesMatch>\nIncludeOptional conf-enabled/*.conf\nIncludeOptional sites-enabled/*.conf\n";
    const DEB_SEC: &str = "ServerTokens OS\nServerSignature On\nTraceEnable Off\n";
    const DEB_STATUS: &str = "<IfModule mod_status.c>\n\t<Location /server-status>\n\t\tSetHandler server-status\n\t\tRequire local\n\t</Location>\n\tExtendedStatus On\n</IfModule>\n";
    const DEB_VHOST: &str = "<VirtualHost *:80>\n\tServerAdmin webmaster@localhost\n\tDocumentRoot /var/www/html\n\tErrorLog ${APACHE_LOG_DIR}/error.log\n</VirtualHost>\n";

    fn debian(docroot_files: &[(&str, &str)], vhost: &str, extra: &[(&str, &str)]) -> tempfile::TempDir {
        let mut f: Vec<(&str, &str)> = vec![
            ("/etc/apache2/apache2.conf", DEB_CONF),
            ("/etc/apache2/ports.conf", "Listen 80\n<IfModule ssl_module>\n\tListen 443\n</IfModule>\n"),
            ("/etc/apache2/mods-enabled/status.load", "LoadModule status_module /usr/lib/apache2/modules/mod_status.so\n"),
            ("/etc/apache2/mods-enabled/status.conf", DEB_STATUS),
            ("/etc/apache2/mods-enabled/autoindex.load", "LoadModule autoindex_module /usr/lib/apache2/modules/mod_autoindex.so\n"),
            ("/etc/apache2/mods-enabled/dir.load", "LoadModule dir_module /usr/lib/apache2/modules/mod_dir.so\n"),
            ("/etc/apache2/mods-enabled/dir.conf", "<IfModule mod_dir.c>\n\tDirectoryIndex index.html index.cgi index.pl index.php index.xhtml index.htm\n</IfModule>\n"),
            ("/etc/apache2/conf-enabled/security.conf", DEB_SEC),
            ("/etc/apache2/sites-enabled/000-default.conf", vhost),
        ];
        f.extend_from_slice(docroot_files);
        f.extend_from_slice(extra);
        // later entries replace earlier files of the same name
        let mut seen: Vec<&str> = Vec::new();
        let mut uniq: Vec<(&str, &str)> = Vec::new();
        for (p, b) in f.into_iter().rev() {
            if !seen.contains(&p) {
                seen.push(p);
                uniq.push((p, b));
            }
        }
        tree(&uniq)
    }

    #[test]
    fn debian_apache_default_gives_only_the_version_info() {
        let d = debian(&[("/var/www/html/index.html", "<html>")], DEB_VHOST, &[]);
        let h = apache_pub(&d);
        assert_eq!(checks(&h), vec![("web_server_tokens", Severity::Info)], "{h:#?}");
        assert!(h[0].title.contains("Apache"));
    }

    #[test]
    fn debian_apache_listing_only_without_an_index_file() {
        // no index file, three files: low
        let d = debian(&[("/var/www/html/a.txt", "x"), ("/var/www/html/b.txt", "x"), ("/var/www/html/.env", "x")], DEB_VHOST, &[]);
        let h = apache_pub(&d);
        assert!(checks(&h).contains(&("web_dir_listing", Severity::Low)), "{h:#?}");
        let l = h.iter().find(|x| x.check == "web_dir_listing").unwrap();
        assert!(l.detail.contains("/var/www/html"), "{}", l.detail);
        // index.php counts as an index (DirectoryIndex of dir.conf)
        let d = debian(&[("/var/www/html/index.php", "<?php"), ("/var/www/html/a.txt", "x")], DEB_VHOST, &[]);
        assert!(!checks(&apache_pub(&d)).iter().any(|c| c.0 == "web_dir_listing"));
        // empty docroot: nothing to list; only dot files: nothing to list
        let d = debian(&[("/var/www/html/.htpasswd", "x")], DEB_VHOST, &[]);
        assert!(!checks(&apache_pub(&d)).iter().any(|c| c.0 == "web_dir_listing"));
        // Options -Indexes in the vhost
        let vh = "<VirtualHost *:80>\nDocumentRoot /var/www/html\n<Directory /var/www/html>\nOptions -Indexes\n</Directory>\n</VirtualHost>\n";
        let d = debian(&[("/var/www/html/a.txt", "x")], vh, &[]);
        assert!(!checks(&apache_pub(&d)).iter().any(|c| c.0 == "web_dir_listing"));
        // `Options None` and a plain `Options FollowSymLinks` reset Indexes
        let vh = "<VirtualHost *:80>\nDocumentRoot /var/www/html\n<Directory /var/www/html>\nOptions FollowSymLinks\n</Directory>\n</VirtualHost>\n";
        let d = debian(&[("/var/www/html/a.txt", "x")], vh, &[]);
        assert!(!checks(&apache_pub(&d)).iter().any(|c| c.0 == "web_dir_listing"));
        // download folder: info
        let vh = "<VirtualHost *:80>\nDocumentRoot /var/www/html/downloads\n</VirtualHost>\n";
        let d = debian(&[("/var/www/html/downloads/a.zip", "x")], vh, &[]);
        let h = apache_pub(&d);
        assert!(checks(&h).contains(&("web_dir_listing", Severity::Info)), "{h:#?}");
        // subfolder without index below a docroot with index: info
        let d = debian(&[("/var/www/html/index.html", "x"), ("/var/www/html/wp-content/uploads/2024/a.jpg", "x")], DEB_VHOST, &[]);
        let h = apache_pub(&d);
        let l = h.iter().find(|x| x.check == "web_dir_listing").expect("subfolders count");
        assert_eq!(l.severity, Severity::Info);
        // no autoindex module: no listing
        let d = debian(&[("/var/www/html/a.txt", "x")], DEB_VHOST, &[("/etc/apache2/mods-enabled/autoindex.load", "")]);
        assert!(!checks(&apache_pub(&d)).iter().any(|c| c.0 == "web_dir_listing"));
    }

    #[test]
    fn htaccess_can_switch_the_listing_off_only_with_allowoverride() {
        let conf = DEB_CONF.replace("<Directory /var/www/>\n\tOptions Indexes FollowSymLinks\n\tAllowOverride None", "<Directory /var/www/>\n\tOptions Indexes FollowSymLinks\n\tAllowOverride All");
        let d = debian(&[("/var/www/html/a.txt", "x"), ("/var/www/html/.htaccess", "Options -Indexes\n")], DEB_VHOST, &[("/etc/apache2/apache2.conf", &conf)]);
        assert!(!checks(&apache_pub(&d)).iter().any(|c| c.0 == "web_dir_listing"));
        // AllowOverride None: the .htaccess is ignored by Apache, so the listing is real
        let d = debian(&[("/var/www/html/a.txt", "x"), ("/var/www/html/.htaccess", "Options -Indexes\n")], DEB_VHOST, &[]);
        assert!(checks(&apache_pub(&d)).contains(&("web_dir_listing", Severity::Low)));
    }

    #[test]
    fn rhel_apache_default() {
        let httpd = "ServerRoot \"/etc/httpd\"\nListen 80\nInclude conf.modules.d/*.conf\nUser apache\nServerAdmin root@localhost\n<Directory />\n    AllowOverride none\n    Require all denied\n</Directory>\nDocumentRoot \"/var/www/html\"\n<Directory \"/var/www\">\n    AllowOverride None\n    Require all granted\n</Directory>\n<Directory \"/var/www/html\">\n    Options Indexes FollowSymLinks\n    AllowOverride None\n    Require all granted\n</Directory>\n<IfModule dir_module>\n    DirectoryIndex index.html\n</IfModule>\nIncludeOptional conf.d/*.conf\n";
        let d = tree(&[
            ("/etc/httpd/conf/httpd.conf", httpd),
            ("/etc/httpd/conf.modules.d/00-base.conf", "LoadModule autoindex_module modules/mod_autoindex.so\nLoadModule dir_module modules/mod_dir.so\nLoadModule status_module modules/mod_status.so\n"),
            ("/etc/httpd/conf.d/welcome.conf", "<LocationMatch \"^/+$\">\n    Options -Indexes\n    ErrorDocument 403 /.noindex.html\n</LocationMatch>\n"),
            ("/var/www/html/.keep", ""),
        ]);
        let a = proc("httpd", &["/usr/sbin/httpd", "-DFOREGROUND"], 0);
        let h = run_with(&d, vec![bound(&a, "::", 80, Scope::Public)], vec![a]);
        // nothing is listed (empty docroot), version and TRACE are information only
        assert_eq!(checks(&h), vec![("web_server_tokens", Severity::Info), ("web_trace_enabled", Severity::Info)], "{h:#?}");
    }

    #[test]
    fn apache_status_page() {
        let status = |access: &str| format!("<Location /server-status>\n SetHandler server-status\n {access}\n</Location>\n");
        let with = |body: &str| debian(&[("/var/www/html/index.html", "x")], DEB_VHOST, &[("/etc/apache2/mods-enabled/status.conf", body)]);
        let st = |h: &[Hit]| h.iter().filter(|x| x.check == "web_server_status").map(|x| x.severity).collect::<Vec<_>>();
        assert_eq!(st(&apache_pub(&with(&status("Require all granted")))), vec![Severity::Medium]);
        assert_eq!(st(&apache_pub(&with(&status("")))), vec![Severity::Medium], "no restriction at all");
        assert_eq!(st(&apache_pub(&with(&status("Order allow,deny\n Allow from all")))), vec![Severity::Medium], "Apache 2.2 syntax");
        assert_eq!(st(&apache_pub(&with(&status("Order deny,allow\n Deny from all\n Allow from 127.0.0.1")))), Vec::<Severity>::new());
        assert!(st(&apache_pub(&with(&status("Require local")))).is_empty());
        assert!(st(&apache_pub(&with(&status("Require ip 10.0.0.0/8")))).is_empty());
        assert!(st(&apache_pub(&with(&status("AuthType Basic\n Require valid-user")))).is_empty());
        assert!(st(&apache_pub(&with(&status("Require all denied")))).is_empty());
        // server-info too
        let info = "<Location /server-info>\n SetHandler server-info\n Require all granted\n</Location>\n";
        let d = debian(&[("/var/www/html/index.html", "x")], DEB_VHOST, &[("/etc/apache2/mods-enabled/status.conf", info), ("/etc/apache2/mods-enabled/info.load", "LoadModule info_module m\n")]);
        assert_eq!(st(&apache_pub(&d)), vec![Severity::Medium]);
        // module not loaded: harmless
        let d = debian(&[("/var/www/html/index.html", "x")], DEB_VHOST, &[("/etc/apache2/mods-enabled/status.conf", &status("Require all granted")), ("/etc/apache2/mods-enabled/status.load", "")]);
        assert!(st(&apache_pub(&d)).is_empty());
    }

    #[test]
    fn apache_status_through_a_local_proxy() {
        // Apache on loopback behind nginx: `Require local` is open for everyone unless the real address is evaluated
        let ng_conf = "http {\n server {\n  listen 80;\n  location / { proxy_pass http://127.0.0.1:8080; }\n }\n}\n";
        let ap_conf = "Listen 127.0.0.1:8080\nLoadModule status_module m\n<Location /server-status>\n SetHandler server-status\n Require local\n</Location>\n";
        let ng = proc("nginx", &["nginx: master process /usr/sbin/nginx"], 0);
        let ap = proc("apache2", &["/usr/sbin/apache2"], 0);
        let bounds = || vec![bound(&ng, "0.0.0.0", 80, Scope::Public), bound(&ap, "127.0.0.1", 8080, Scope::Loopback)];
        let d = tree(&[("/etc/nginx/nginx.conf", ng_conf), ("/etc/apache2/apache2.conf", ap_conf)]);
        let h = run_with(&d, bounds(), vec![ng.clone(), ap.clone()]);
        let st: Vec<_> = h.iter().filter(|x| x.check == "web_server_status").collect();
        assert_eq!(st.len(), 1, "{h:#?}");
        assert_eq!(st[0].severity, Severity::Medium);
        assert!(st[0].title.contains("through the proxy"));
        // real address evaluated: no finding
        let d = tree(&[("/etc/nginx/nginx.conf", ng_conf), ("/etc/apache2/apache2.conf", &format!("LoadModule remoteip_module m\nRemoteIPHeader X-Forwarded-For\n{ap_conf}"))]);
        assert!(!run_with(&d, bounds(), vec![ng.clone(), ap.clone()]).iter().any(|x| x.check == "web_server_status"));
        // the front server answers the page itself
        let blocked = ng_conf.replace("location / {", "location = /server-status { return 404; }\n  location / {");
        let d = tree(&[("/etc/nginx/nginx.conf", &blocked), ("/etc/apache2/apache2.conf", ap_conf)]);
        assert!(!run_with(&d, bounds(), vec![ng.clone(), ap.clone()]).iter().any(|x| x.check == "web_server_status"));
        // no proxy in front: loopback Apache is not judged at all (development machine)
        let d = tree(&[("/etc/apache2/apache2.conf", ap_conf)]);
        assert!(run_with(&d, vec![bound(&ap, "127.0.0.1", 8080, Scope::Loopback)], vec![ap.clone()]).is_empty());
    }

    #[test]
    fn apache_version_and_trace_variants() {
        let with = |sec: &str| debian(&[("/var/www/html/index.html", "x")], DEB_VHOST, &[("/etc/apache2/conf-enabled/security.conf", sec)]);
        assert!(apache_pub(&with("ServerTokens Prod\nServerSignature Off\nTraceEnable Off\n")).is_empty());
        assert!(apache_pub(&with("ServerTokens ProductOnly\nServerSignature Off\nTraceEnable Off\n")).is_empty());
        for v in ["Full", "OS", "Minor", "Minimal", "Major"] {
            let h = apache_pub(&with(&format!("ServerTokens {v}\nServerSignature Off\nTraceEnable Off\n")));
            assert_eq!(checks(&h), vec![("web_server_tokens", Severity::Info)], "{v}");
        }
        // signature alone, last definition wins
        assert_eq!(checks(&apache_pub(&with("ServerTokens Prod\nServerSignature EMail\nTraceEnable Off\n"))), vec![("web_server_tokens", Severity::Info)]);
        assert!(apache_pub(&with("ServerTokens Full\nServerTokens Prod\nServerSignature Off\nTraceEnable Off\n")).is_empty());
        // TRACE
        assert_eq!(checks(&apache_pub(&with("ServerTokens Prod\nServerSignature Off\nTraceEnable On\n"))), vec![("web_trace_enabled", Severity::Info)]);
        assert_eq!(checks(&apache_pub(&with("ServerTokens Prod\nServerSignature Off\n"))), vec![("web_trace_enabled", Severity::Info)], "default is On");
        assert_eq!(checks(&apache_pub(&with("ServerTokens Prod\nServerSignature Off\nTraceEnable extended\n"))), vec![("web_trace_enabled", Severity::Info)]);
        // not evaluated parts do not count
        assert!(apache_pub(&with("<IfDefine Hardened>\nServerTokens Prod\n</IfDefine>\nServerTokens Prod\nServerSignature Off\nTraceEnable Off\n")).is_empty());
    }

    #[test]
    fn apache_root_directory_open() {
        let conf = |dir: &str| DEB_CONF.replace("<Directory />\n\tOptions FollowSymLinks\n\tAllowOverride None\n\tRequire all denied\n</Directory>", dir);
        let with = |dir: &str| debian(&[("/var/www/html/index.html", "x")], DEB_VHOST, &[("/etc/apache2/apache2.conf", &conf(dir))]);
        let n = |h: &[Hit]| h.iter().filter(|x| x.check == "web_fs_root_open").count();
        assert_eq!(n(&apache_pub(&with("<Directory />\nRequire all granted\n</Directory>"))), 1);
        assert_eq!(n(&apache_pub(&with("<Directory />\nOrder allow,deny\nAllow from all\n</Directory>"))), 1);
        assert_eq!(n(&apache_pub(&with("<Directory />\nAllowOverride All\n</Directory>"))), 1, "nothing closes it and .htaccess may reopen");
        assert_eq!(n(&apache_pub(&with("<Directory />\nAllowOverride None\n</Directory>"))), 0);
        assert_eq!(n(&apache_pub(&with("<Directory />\nAllowOverride All\nRequire all denied\n</Directory>"))), 0);
        assert_eq!(n(&apache_pub(&with("<Directory />\nOrder deny,allow\nDeny from all\n</Directory>"))), 0);
        assert_eq!(n(&apache_pub(&with(""))), 0, "no section: no finding");
        let h = apache_pub(&with("<Directory />\nRequire all granted\n</Directory>"));
        assert_eq!(h.iter().find(|x| x.check == "web_fs_root_open").unwrap().severity, Severity::Low);
    }

    #[test]
    fn apache_skips_loopback_only_servers_and_vhosts() {
        let a = proc("apache2", &["/usr/sbin/apache2"], 0);
        let vh = "<VirtualHost 127.0.0.1:8080>\nDocumentRoot /var/www/dev\n</VirtualHost>\n";
        let d = debian(&[("/var/www/dev/a.txt", "x")], vh, &[]);
        // development machine: only loopback listener, nothing in front
        assert!(run_with(&d, vec![bound(&a, "127.0.0.1", 8080, Scope::Loopback)], vec![a.clone()]).is_empty());
        // public listener but the vhost itself is loopback only: its folder is not judged
        let hits = run_with(&d, vec![bound(&a, "0.0.0.0", 80, Scope::Public)], vec![a.clone()]);
        assert!(!hits.iter().any(|x| x.check == "web_dir_listing"), "{hits:#?}");
    }

    #[test]
    fn container_servers_get_no_image_default_hints() {
        // a container (foreign): read through the process root; in the tests the root is the temp folder
        let d = debian(&[("/var/www/html/index.html", "x")], DEB_VHOST, &[("/etc/apache2/conf-enabled/security.conf", "")]);
        let mut a = proc("apache2", &["/usr/sbin/apache2"], 0);
        a.foreign = true;
        let root = d.path().to_string_lossy().into_owned();
        let host = FsRoot::host(&root);
        let r = analyze(&[bound(&a, "0.0.0.0", 8080, Scope::Public)], &[], &host, &|_| Some(FsRoot::host(&root)));
        assert!(r.hits.is_empty(), "{:#?}", r.hits);
        // but a real finding is reported, with the container marked
        let d = debian(&[("/var/www/html/a.txt", "x")], DEB_VHOST, &[]);
        let root = d.path().to_string_lossy().into_owned();
        let host = FsRoot::host(&root);
        let r = analyze(&[bound(&a, "0.0.0.0", 8080, Scope::Public)], &[], &host, &|_| Some(FsRoot::host(&root)));
        assert!(r.hits.iter().any(|x| x.check == "web_dir_listing" && x.title.contains("[Container PID")), "{:#?}", r.hits);
    }

    const NG_HEAD: &str = "user www-data;\nworker_processes auto;\nevents { worker_connections 768; }\nhttp {\n\tsendfile on;\n\t# server_tokens off;\n\tinclude /etc/nginx/mime.types;\n\tinclude /etc/nginx/conf.d/*.conf;\n\tinclude /etc/nginx/sites-enabled/*;\n}\n";

    fn nginx_tree(site: &str, extra: &[(&str, &str)]) -> tempfile::TempDir {
        let mut f: Vec<(&str, &str)> = vec![("/etc/nginx/nginx.conf", NG_HEAD), ("/etc/nginx/mime.types", "types { text/html html; }"), ("/etc/nginx/sites-enabled/default", site)];
        for e in extra {
            f.retain(|x| x.0 != e.0);
            f.push(*e);
        }
        tree(&f)
    }

    #[test]
    fn nginx_default_gives_only_the_version_info() {
        let site = "server {\n\tlisten 80 default_server;\n\tlisten [::]:80 default_server;\n\troot /var/www/html;\n\tindex index.html index.htm index.nginx-debian.html;\n\tserver_name _;\n\tlocation / {\n\t\ttry_files $uri $uri/ =404;\n\t}\n}\n";
        let d = nginx_tree(site, &[("/var/www/html/index.nginx-debian.html", "x")]);
        let h = nginx_pub(&d);
        assert_eq!(checks(&h), vec![("web_server_tokens", Severity::Info)], "{h:#?}");
        assert!(h[0].title.contains("nginx"));
    }

    #[test]
    fn nginx_tokens_variants() {
        let site = "server { listen 80; root /var/www/html; }";
        let head = |t: &str| format!("events {{}}\nhttp {{\n{t}\n include /etc/nginx/sites-enabled/*;\n}}\n");
        let n = |t: &str, site: &str| {
            let d = nginx_tree(site, &[("/etc/nginx/nginx.conf", &head(t))]);
            nginx_pub(&d).iter().filter(|x| x.check == "web_server_tokens").count()
        };
        assert_eq!(n("server_tokens off;", site), 0);
        assert_eq!(n("server_tokens on;", site), 1);
        assert_eq!(n("server_tokens build;", site), 1);
        assert_eq!(n("", site), 1, "missing = on");
        assert_eq!(n("# server_tokens off;", site), 1, "commented out");
        // off only in one of two servers
        assert_eq!(n("", "server { listen 80; server_tokens off; }\nserver { listen 81; }"), 1);
        assert_eq!(n("", "server { listen 80; server_tokens off; }\nserver { listen 81; server_tokens off; }"), 0);
        // the value sits in a nested block of another directive: "server_tokens off" in a map is not the setting
        assert_eq!(n("map $x $y { server_tokens off; }", site), 1);
    }

    #[test]
    fn nginx_stub_status_and_autoindex() {
        let head = "events {}\nhttp {\n server_tokens off;\n include /etc/nginx/sites-enabled/*;\n}\n";
        let mk = |site: &str, files: &[(&str, &str)]| {
            let mut extra: Vec<(&str, &str)> = vec![("/etc/nginx/nginx.conf", head)];
            extra.extend_from_slice(files);
            nginx_tree(site, &extra)
        };
        let st = |site: &str| {
            let d = mk(site, &[]);
            nginx_pub(&d).iter().filter(|x| x.check == "web_server_status").map(|x| x.severity).collect::<Vec<_>>()
        };
        assert_eq!(st("server { listen 80; location /nginx_status { stub_status; } }"), vec![Severity::Low]);
        assert_eq!(st("server { listen 80; location /nginx_status { stub_status on; } }"), vec![Severity::Low]);
        assert!(st("server { listen 80; location /nginx_status { stub_status; allow 127.0.0.1; deny all; } }").is_empty());
        assert!(st("server { listen 80; allow 10.0.0.0/8; deny all; location /s { stub_status; } }").is_empty(), "inherited from the server block");
        assert!(st("server { listen 80; location /s { stub_status; auth_basic \"x\"; auth_basic_user_file /etc/nginx/ht; } }").is_empty());
        assert!(st("server { listen 127.0.0.1:8081; location /s { stub_status; } }").is_empty(), "loopback server");
        assert!(st("server { listen 80; location /s { # stub_status;\n return 404; } }").is_empty());
        // autoindex
        let ai = |site: &str, files: &[(&str, &str)]| {
            let d = mk(site, files);
            nginx_pub(&d).into_iter().filter(|x| x.check == "web_dir_listing").map(|x| x.severity).collect::<Vec<_>>()
        };
        let site = "server { listen 80; root /var/www/html; location / { autoindex on; } }";
        assert_eq!(ai(site, &[("/var/www/html/a.txt", "x")]), vec![Severity::Low]);
        assert_eq!(ai(site, &[("/var/www/html/index.html", "x"), ("/var/www/html/a.txt", "x")]), Vec::<Severity>::new());
        assert!(ai("server { listen 80; root /var/www/html; location / { autoindex off; } }", &[("/var/www/html/a.txt", "x")]).is_empty());
        assert!(ai("server { listen 80; root /var/www/html; # autoindex on;\n }", &[("/var/www/html/a.txt", "x")]).is_empty());
        assert!(ai("server { listen 127.0.0.1:8082; root /var/www/html; autoindex on; }", &[("/var/www/html/a.txt", "x")]).is_empty(), "development case");
        assert_eq!(ai("server { listen 80; root /var/www; location /files/ { autoindex on; } }", &[("/var/www/files/a.zip", "x")]), vec![Severity::Info], "download folder");
        assert_eq!(ai("server { listen 80; location /d/ { alias /srv/pub/; autoindex on; } }", &[("/srv/pub/a.zip", "x")]), vec![Severity::Info]);
        assert_eq!(ai("server { listen 80; root /var/www/html; index home.html; autoindex on; }", &[("/var/www/html/index.html", "x")]), vec![Severity::Low], "own index list: index.html is not an index here");
        assert!(ai("server { listen 80; root /var/www/html; location ~ ^/x { autoindex on; } }", &[("/var/www/html/a.txt", "x")]).is_empty(), "regex location: not resolved");
    }

    #[test]
    fn nginx_loopback_server_behind_apache_front_counts() {
        // Apache in front forwards to an nginx on loopback: the loopback server is reachable through it
        let ap = proc("apache2", &["/usr/sbin/apache2"], 0);
        let ng = proc("nginx", &["nginx: master process /usr/sbin/nginx"], 0);
        let d = tree(&[
            ("/etc/apache2/apache2.conf", "Listen 80\n<VirtualHost *:80>\nProxyPass / http://127.0.0.1:8081/\n</VirtualHost>\n"),
            ("/etc/nginx/nginx.conf", "http { server_tokens off; server { listen 127.0.0.1:8081; root /var/www/app; autoindex on; } }"),
            ("/var/www/app/a.txt", "x"),
        ]);
        let h = run_with(&d, vec![bound(&ap, "0.0.0.0", 80, Scope::Public), bound(&ng, "127.0.0.1", 8081, Scope::Loopback)], vec![ap, ng]);
        assert!(h.iter().any(|x| x.check == "web_dir_listing" && x.title.contains("nginx")), "{h:#?}");
    }

    #[test]
    fn php_fpm_pool_as_root() {
        let m = proc("php-fpm8.2", &["php-fpm: master process (/etc/php/8.2/fpm/php-fpm.conf)"], 0);
        let fs = |pool: &str| tree(&[("/etc/php/8.2/fpm/php-fpm.conf", "[global]\ninclude=/etc/php/8.2/fpm/pool.d/*.conf\n"), ("/etc/php/8.2/fpm/pool.d/www.conf", pool)]);
        let go = |pool: &str, uid: u32| {
            let mut p = m.clone();
            p.uid = uid;
            run_with(&fs(pool), vec![], vec![p]).into_iter().filter(|x| x.check == "php_fpm_pool_root").collect::<Vec<_>>()
        };
        let h = go("[www]\nuser = root\ngroup = root\nlisten = /run/php/x.sock\n", 0);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].severity, Severity::Low);
        assert!(h[0].title.ends_with("www"));
        assert_eq!(go("[web1]\nuser = 0\n", 0).len(), 1, "uid 0");
        assert!(go("[www]\nuser = www-data\n", 0).is_empty());
        assert!(go("[www]\n;user = root\nuser = www-data\n", 0).is_empty(), "comment");
        assert!(go("[www]\nuser = root\n", 33).is_empty(), "a master that is not root cannot start a root pool");
        assert_eq!(go("[a]\nuser = www-data\n[b]\nuser = root\n", 0).len(), 1);
    }

    #[test]
    fn nothing_without_a_listener_and_offline_mode() {
        // a web server process without listener: not judged
        let a = proc("apache2", &["/usr/sbin/apache2"], 0);
        let d = debian(&[("/var/www/html/a.txt", "x")], DEB_VHOST, &[]);
        assert!(run_with(&d, vec![], vec![a]).is_empty());
        // offline (mounted system): configuration found = judged
        let root = FsRoot::host(&d.path().to_string_lossy());
        let r = analyze_offline(&root, &d.path().to_string_lossy());
        assert!(r.hits.iter().any(|x| x.check == "web_dir_listing"));
        assert!(r.hits.iter().all(|x| x.path.as_deref().is_none_or(|p| p.starts_with(&*d.path().to_string_lossy()))));
        // an empty system: silent
        let e = tree(&[("/etc/hostname", "x")]);
        assert!(analyze_offline(&FsRoot::host(&e.path().to_string_lossy()), "").hits.is_empty());
    }

    #[test]
    fn hostile_configurations_end_quickly_and_silently() {
        let a = proc("apache2", &["/usr/sbin/apache2"], 0);
        let t0 = std::time::Instant::now();
        // include loop
        let d = tree(&[("/etc/apache2/apache2.conf", "Include a.conf\n"), ("/etc/apache2/a.conf", "Include apache2.conf\nInclude a.conf\n")]);
        let hh = run_with(&d, vec![bound(&a, "0.0.0.0", 80, Scope::Public)], vec![a.clone()]);
        assert!(hh.iter().all(|x| x.severity == Severity::Info), "an include loop only leaves the information about missing settings: {hh:#?}");
        // 5000 included files: finding based on absence (tokens) is not trusted, presence based ones still are
        let mut files: Vec<(String, String)> = (0..5000).map(|i| (format!("/etc/apache2/sites-enabled/{i:05}.conf"), format!("# {i}\n"))).collect();
        files.push(("/etc/apache2/apache2.conf".into(), "IncludeOptional sites-enabled/*.conf\n<Directory />\nRequire all granted\n</Directory>\n".into()));
        let refs: Vec<(&str, &str)> = files.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let d = tree(&refs);
        let h = run_with(&d, vec![bound(&a, "0.0.0.0", 80, Scope::Public)], vec![a.clone()]);
        assert_eq!(checks(&h), vec![("web_fs_root_open", Severity::Low)], "{h:#?}");
        // a 1 GiB sparse file as configuration, a FIFO and a link to /dev/zero
        let d = tree(&[("/etc/apache2/apache2.conf", "IncludeOptional big.conf\nIncludeOptional fifo.conf\nIncludeOptional zero.conf\nServerTokens Prod\nServerSignature Off\nTraceEnable Off\n")]);
        let p = d.path().join("etc/apache2");
        std::fs::File::create(p.join("big.conf")).unwrap().set_len(1 << 30).unwrap();
        assert!(std::process::Command::new("mkfifo").arg(p.join("fifo.conf")).status().unwrap().success());
        std::os::unix::fs::symlink("/dev/zero", p.join("zero.conf")).unwrap();
        assert!(run_with(&d, vec![bound(&a, "0.0.0.0", 80, Scope::Public)], vec![a.clone()]).is_empty());
        // binary garbage, CRLF, UTF-16 and very long lines
        let long = format!("ServerTokens {}\n", "x".repeat(900_000));
        let d = tree(&[("/etc/apache2/apache2.conf", &long), ("/etc/nginx/nginx.conf", "\u{feff}h\0t\0t\0p\0 \0{\0")]);
        let n = proc("nginx", &["nginx: master process"], 0);
        let _ = run_with(&d, vec![bound(&a, "0.0.0.0", 80, Scope::Public), bound(&n, "0.0.0.0", 81, Scope::Public)], vec![a.clone(), n]);
        let d = tree(&[("/etc/apache2/apache2.conf", "ServerTokens Prod\r\nServerSignature Off\r\nTraceEnable Off\r\n")]);
        assert!(run_with(&d, vec![bound(&a, "0.0.0.0", 80, Scope::Public)], vec![a.clone()]).is_empty(), "CRLF");
        assert!(t0.elapsed() < std::time::Duration::from_secs(20), "{:?}", t0.elapsed());
    }

    #[test]
    fn symlink_loop_and_deep_docroot_are_not_followed() {
        let a = proc("apache2", &["/usr/sbin/apache2"], 0);
        let d = debian(&[("/var/www/html/x/a.txt", "x")], DEB_VHOST, &[]);
        let root = d.path().join("var/www/html");
        std::os::unix::fs::symlink(&root, root.join("x/loop")).unwrap();
        std::os::unix::fs::symlink("/", root.join("rootlink")).unwrap();
        // 200 nested folders
        let mut deep = root.clone();
        for i in 0..200 {
            deep = deep.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&deep).unwrap();
        let t0 = std::time::Instant::now();
        let h = run_with(&d, vec![bound(&a, "0.0.0.0", 80, Scope::Public)], vec![a]);
        assert!(t0.elapsed() < std::time::Duration::from_secs(5));
        assert!(h.iter().any(|x| x.check == "web_dir_listing"));
        let l = h.iter().find(|x| x.check == "web_dir_listing").unwrap();
        assert!(!l.detail.contains("loop") && !l.detail.contains("rootlink"), "{}", l.detail);
    }

    #[test]
    fn many_folders_are_sampled_with_limits() {
        let a = proc("apache2", &["/usr/sbin/apache2"], 0);
        let mut files: Vec<(String, String)> = Vec::new();
        for i in 0..300 {
            files.push((format!("/var/www/html/f{i:03}/x.txt"), "x".into()));
        }
        files.push(("/var/www/html/index.html".into(), "x".into()));
        let refs: Vec<(&str, &str)> = files.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let d = debian(&refs, DEB_VHOST, &[]);
        let h = run_with(&d, vec![bound(&a, "0.0.0.0", 80, Scope::Public)], vec![a]);
        let l = h.iter().find(|x| x.check == "web_dir_listing").unwrap();
        assert_eq!(l.severity, Severity::Info);
        assert!(l.detail.contains("… "), "examples are capped: {}", l.detail);
    }


    #[test]
    fn hosting_server_with_hundreds_of_vhosts_reads_a_bounded_number_of_folders() {
        let a = proc("apache2", &["/usr/sbin/apache2"], 0);
        let mut vh = String::from("<Directory /srv>\nOptions Indexes\nRequire all granted\n</Directory>\n");
        let mut files: Vec<(String, String)> = Vec::new();
        for i in 0..300 {
            vh.push_str(&format!("<VirtualHost *:80>\nServerName s{i}.example\nDocumentRoot /srv/s{i}\n</VirtualHost>\n"));
            files.push((format!("/srv/s{i}/a.txt"), "x".into()));
        }
        files.push(("/etc/apache2/apache2.conf".into(), format!("LoadModule autoindex_module m\n{vh}")));
        let refs: Vec<(&str, &str)> = files.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let d = tree(&refs);
        let h = run_with(&d, vec![bound(&a, "0.0.0.0", 80, Scope::Public)], vec![a]);
        let l = h.iter().find(|x| x.check == "web_dir_listing").expect("listing found");
        let more: usize = l.detail.split("… ").nth(1).and_then(|s| s.split(' ').next()).and_then(|n| n.parse().ok()).unwrap_or(0);
        assert!(more + 5 <= MAX_SAMPLE_TOTAL, "{}", l.detail);
    }

    #[test]
    fn distribution_layouts_are_found_and_read() {
        let off = |d: &tempfile::TempDir| analyze_offline(&FsRoot::host(&d.path().to_string_lossy()), "").hits;
        // Docker httpd image: /usr/local/apache2, ServerRoot from the file, DocumentRoot with index.html
        let d = tree(&[
            ("/usr/local/apache2/conf/httpd.conf", "ServerRoot \"/usr/local/apache2\"\nListen 80\nLoadModule autoindex_module modules/mod_autoindex.so\nLoadModule dir_module modules/mod_dir.so\nDocumentRoot \"/usr/local/apache2/htdocs\"\n<Directory />\n    AllowOverride none\n    Require all denied\n</Directory>\n<Directory \"/usr/local/apache2/htdocs\">\n    Options Indexes FollowSymLinks\n    AllowOverride None\n    Require all granted\n</Directory>\n<IfModule dir_module>\n    DirectoryIndex index.html\n</IfModule>\nInclude conf/extra/httpd-info.conf\n"),
            ("/usr/local/apache2/conf/extra/httpd-info.conf", "# nothing\n"),
            ("/usr/local/apache2/htdocs/index.html", "<html><body><h1>It works!</h1></body></html>"),
        ]);
        let h = off(&d);
        assert_eq!(checks(&h), vec![("web_server_tokens", Severity::Info), ("web_trace_enabled", Severity::Info)], "{h:#?}");
        // cPanel: /etc/apache2/conf/httpd.conf with absolute includes
        let d = tree(&[
            ("/etc/apache2/conf/httpd.conf", "Include \"/etc/apache2/conf.d/includes/pre_main_global.conf\"\nServerTokens ProductOnly\nTraceEnable Off\nServerSignature Off\n"),
            ("/etc/apache2/conf.d/includes/pre_main_global.conf", "# cPanel\n<Directory />\n    Options ExecCGI FollowSymLinks\n    AllowOverride None\n</Directory>\n"),
        ]);
        assert!(off(&d).is_empty(), "{:#?}", off(&d));
        // Remi FPM (RHEL): /etc/opt/remi/php83/php-fpm.conf + php-fpm.d
        let d = tree(&[
            ("/etc/opt/remi/php83/php-fpm.conf", "[global]\npid = /var/opt/remi/php83/run/php-fpm/php-fpm.pid\ninclude=/etc/opt/remi/php83/php-fpm.d/*.conf\n"),
            ("/etc/opt/remi/php83/php-fpm.d/www.conf", "[www]\nuser = root\ngroup = root\nlisten = 127.0.0.1:9000\n"),
        ]);
        assert_eq!(checks(&off(&d)), vec![("php_fpm_pool_root", Severity::Low)]);
        // Alpine FPM: relative include `etc/php83/php-fpm.d/*.conf`
        let d = tree(&[
            ("/etc/php83/php-fpm.conf", "[global]\ninclude=etc/php83/php-fpm.d/*.conf\n"),
            ("/etc/php83/php-fpm.d/www.conf", "[www]\nuser = nobody\ngroup = nobody\nlisten = 127.0.0.1:9000\n"),
        ]);
        assert!(off(&d).is_empty());
        let d = tree(&[("/etc/php83/php-fpm.conf", "[global]\ninclude=etc/php83/php-fpm.d/*.conf\n"), ("/etc/php83/php-fpm.d/www.conf", "[www]\nuser = root\n")]);
        assert_eq!(checks(&off(&d)), vec![("php_fpm_pool_root", Severity::Low)], "relative include is found below /");
        // Plesk FPM and cPanel FPM
        let d = tree(&[("/opt/plesk/php/8.2/etc/php-fpm.conf", "[global]\ninclude=/opt/plesk/php/8.2/etc/php-fpm.d/*.conf\n"), ("/opt/plesk/php/8.2/etc/php-fpm.d/www.conf", "[www]\nuser = root\n")]);
        assert_eq!(checks(&off(&d)), vec![("php_fpm_pool_root", Severity::Low)]);
        let d = tree(&[("/opt/cpanel/ea-php82/root/etc/php-fpm.conf", "[global]\ninclude=/opt/cpanel/ea-php82/root/etc/php-fpm.d/*.conf\n"), ("/opt/cpanel/ea-php82/root/etc/php-fpm.d/x.conf", "[x]\nuser = root\n")]);
        assert_eq!(checks(&off(&d)), vec![("php_fpm_pool_root", Severity::Low)]);
        // SUSE: /etc/apache2/httpd.conf with absolute includes and vhosts.d
        let d = tree(&[
            ("/etc/apache2/httpd.conf", "Include /etc/apache2/sysconfig.d/loadmodule.conf\nInclude /etc/apache2/conf.d/*.conf\nInclude /etc/apache2/vhosts.d/*.conf\nServerTokens Prod\nTraceEnable Off\nServerSignature Off\n"),
            ("/etc/apache2/sysconfig.d/loadmodule.conf", "LoadModule autoindex_module /usr/lib64/apache2-prefork/mod_autoindex.so\n"),
            ("/etc/apache2/vhosts.d/a.conf", "<VirtualHost *:80>\nDocumentRoot /srv/www/htdocs\n<Directory /srv/www/htdocs>\nOptions Indexes\nRequire all granted\n</Directory>\n</VirtualHost>\n"),
            ("/srv/www/htdocs/data.zip", "x"),
        ]);
        assert_eq!(checks(&off(&d)), vec![("web_dir_listing", Severity::Low)]);
        // nginx: Alpine `http.d`, SUSE `vhosts.d`, Arch single file
        let d = tree(&[("/etc/nginx/nginx.conf", "http {\n include /etc/nginx/http.d/*.conf;\n}\n"), ("/etc/nginx/http.d/default.conf", "server {\n listen 80 default_server;\n root /var/lib/nginx/html;\n autoindex on;\n}\n"), ("/var/lib/nginx/html/secret.txt", "x")]);
        assert!(checks(&off(&d)).contains(&("web_dir_listing", Severity::Low)));
        // Apache 2.4.6 on CentOS 7 / Ubuntu 16.04 style files
        let d = tree(&[
            ("/etc/httpd/conf/httpd.conf", "ServerRoot \"/etc/httpd\"\nListen 80\nInclude conf.modules.d/*.conf\nDocumentRoot \"/var/www/html\"\n<Directory />\n    AllowOverride none\n    Require all denied\n</Directory>\nIncludeOptional conf.d/*.conf\n"),
            ("/etc/httpd/conf.modules.d/00-base.conf", "LoadModule autoindex_module modules/mod_autoindex.so\n"),
            ("/var/www/html/index.html", "x"),
        ]);
        assert_eq!(checks(&off(&d)), vec![("web_server_tokens", Severity::Info), ("web_trace_enabled", Severity::Info)]);
    }
    #[test]
    fn remote_mount_docroot_is_not_touched() {
        let d = debian(&[("/var/www/html/a.txt", "x")], DEB_VHOST, &[]);
        let fs = FsRoot::host(&d.path().to_string_lossy());
        let rd = Rd::with_remote(&fs, vec!["/var/www".into()]);
        let index: HashSet<String> = ["index.html".to_string()].into_iter().collect();
        assert!(listing_dirs(&rd, "/var/www/html", &index, &|_| true, &std::cell::Cell::new(150)).is_empty());
        let rd = Rd::new(&fs);
        assert_eq!(listing_dirs(&rd, "/var/www/html", &index, &|_| true, &std::cell::Cell::new(150)).len(), 1);
    }

    #[test]
    fn category_and_names_are_the_central_names() {
        // the check names must be the ones the central server already knows (CheckParts::HARDENING)
        let d = debian(&[("/var/www/html/a.txt", "x")], DEB_VHOST, &[]);
        let names: HashSet<&str> = apache_pub(&d).iter().map(|x| x.check).collect();
        for n in &names {
            assert!(matches!(*n, "web_dir_listing" | "web_server_status" | "web_server_tokens" | "web_trace_enabled" | "web_fs_root_open" | "php_fpm_pool_root"), "{n}");
        }
    }

    #[test]
    fn end_to_end_check_offline_uses_the_modules() {
        let d = debian(&[("/var/www/html/a.txt", "x")], DEB_VHOST, &[]);
        std::fs::create_dir_all(d.path().join("etc")).unwrap();
        let rep = crate::run(crate::CheckConfig { sysroot: d.path().to_string_lossy().into_owned(), offline: true, skip_suid_scan: true, skip_dpkg_verify: true, ..Default::default() });
        let hard: Vec<&crate::Finding> = rep.findings.iter().filter(|f| f.check.starts_with("web_")).collect();
        assert!(hard.iter().any(|f| f.check == "web_dir_listing" && f.category == Category::Hardening), "{hard:#?}");
        assert!(hard.iter().all(|f| f.category == Category::Hardening));
        assert!(rep.stats.contains_key("webconf_servers"));
        // hardening never turns the light red
        assert!(rep.summary.iter().any(|c| c.category == Category::Hardening && c.light != "red"));
    }
}
