//! Pending package updates (patch automation, stage S0). **Read only**: no `apt-get update`, no `apt list`, no package
//! manager call that could refresh, lock or load anything. The agent reads what the host already has:
//!
//! - apt: the package index in `/var/lib/apt/lists/*_Packages` (kept up to date by the host's own `apt update` /
//!   `unattended-upgrades` / `apt-daily`) compared with `/var/lib/dpkg/status`. A candidate comes from a suite that apt
//!   itself would use (no `NotAutomatic` suites such as backports); a candidate from a security suite is marked.
//! - dnf/yum (RPM family): the `updateinfo.xml` advisories that dnf cached in `/var/cache/dnf/*/repodata` (security
//!   advisories with CVE ids, plus bugfix/enhancement advisories) compared with `rpm -qa` (one call, time limit, result
//!   cached until the rpm database or the metadata changes). Without cached metadata: honestly "unavailable".
//! - Not supported (apk, zypper, anything unknown): `status = unavailable`, with a reason – never an error.
//!
//! The result only describes the index state the host has itself ("index_age_s" says how old that is); it is cached by
//! file timestamps, so a normal inventory run (every 10 minutes) does not parse anything unless something changed.
//! Everything is bounded (time budget, byte budget, entry cap) and fail-open: on any problem the field is still sent,
//! with `status` and `reason`, and the rest of the inventory is untouched.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

/// Most entries in `pending` (the totals are always exact); security and kernel entries come first
pub const MAX_PENDING: usize = 200;
/// Time budget for reading all indexes (a cold run on a large Debian/Ubuntu system takes well under a second)
const BUDGET: Duration = Duration::from_secs(12);
/// Byte budget for all index files together
const MAX_INDEX_BYTES: u64 = 1536 << 20;

#[derive(Serialize, Debug, Default, Clone, PartialEq)]
pub struct Pending {
    /// binary package name
    pub name: String,
    pub arch: String,
    pub installed: String,
    pub candidate: String,
    /// the candidate comes from a security suite (apt) or a security advisory (dnf)
    pub security: bool,
    /// kernel package (a reboot or a live patch is needed to benefit)
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub kernel: bool,
    /// a reboot is probably needed after the update (kernel, libc, systemd …) – a hint, not a measurement
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub reboot_hint: bool,
    /// suite (apt) or advisory type (dnf) the candidate comes from
    pub origin: String,
    /// source package if it differs from `name` (the central server matches vulnerabilities per source package)
    #[serde(skip_serializing_if = "String::is_empty")]
    pub src: String,
    /// CVE ids only where the host's metadata names them (dnf `updateinfo`); apt metadata has none
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cves: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<String>,
    /// severity named by the advisory (dnf): Low | Moderate | Important | Critical
    #[serde(skip_serializing_if = "String::is_empty")]
    pub severity: String,
}

#[derive(Serialize, Debug, Default, Clone, PartialEq)]
pub struct Livepatch {
    /// a kernel live patching mechanism is active (kernel livepatch API, KernelCare)
    pub active: bool,
    /// kernel_livepatch | kcare | canonical | none
    pub kind: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub patches: Vec<String>,
}

#[derive(Serialize, Debug, Default, Clone, PartialEq)]
pub struct Updates {
    /// apt | dnf | yum | apk | zypper | none
    pub manager: String,
    /// apt_lists | updateinfo | none
    pub method: String,
    /// ok | partial (cut by a limit or only part of the sources readable) | unavailable
    pub status: String,
    /// why `partial`/`unavailable`: no_manager | no_index | compressed_index | no_metadata | rpm_missing | timeout |
    /// too_large | unreadable | not_supported
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    /// all = every newer package of the enabled suites; advisories = only what the cached advisories name
    pub coverage: String,
    /// age of the host's own package index in seconds (a pending list is only as fresh as the host's `apt update`)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index_age_s: Option<u64>,
    pub total: u32,
    pub security: u32,
    /// updates of held packages (`apt-mark hold`), not counted in `total`
    pub held: u32,
    pub truncated: bool,
    /// the host's apt pins (`/etc/apt/preferences(.d)`, `APT::Default-Release`) contain something the agent does not
    /// evaluate (regex names, origin pins, downgrade priorities): the candidates follow the default priorities
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub pins_ignored: bool,
    /// automatic updates are configured (unattended-upgrades / dnf-automatic) – read from configuration only
    pub auto_updates: bool,
    pub pending: Vec<Pending>,
    pub livepatch: Livepatch,
    /// packages named in /var/run/reboot-required.pkgs (Debian/Ubuntu), at most 20
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reboot_pkgs: Vec<String>,
    /// duration of the last real scan in milliseconds and the bytes of package metadata read (0 = nothing read) – so the
    /// load of this feature stays visible (a cached run does not scan again)
    pub scan_ms: u32,
    pub read_bytes: u64,
}

impl Updates {
    fn unavailable(manager: &str, reason: &str) -> Updates {
        Updates { manager: manager.into(), method: "none".into(), status: "unavailable".into(), reason: reason.into(), coverage: "none".into(), ..Default::default() }
    }

    /// Short stable text for the inventory fingerprint: a change of the pending set resends the inventory
    pub fn fingerprint(&self) -> String {
        let mut s = format!("{}:{}:{}:{}", self.manager, self.status, self.total, self.security);
        let mut v: Vec<String> = self.pending.iter().map(|p| format!("{}={}>{}", p.name, p.installed, p.candidate)).collect();
        v.sort();
        for p in v {
            s.push('|');
            s.push_str(&p);
        }
        s.push_str(&format!(":lp={}", self.livepatch.active));
        s
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Version comparison
// ---------------------------------------------------------------------------------------------------------------

fn order(c: Option<u8>) -> i32 {
    match c {
        None => 0,
        Some(b'~') => -1,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => c as i32,
        Some(c) => c as i32 + 256,
    }
}

fn verrevcmp(a: &[u8], b: &[u8]) -> Ordering {
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() || j < b.len() {
        let mut first_diff = 0i32;
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let (ac, bc) = (order(a.get(i).copied()), order(b.get(j).copied()));
            if ac != bc {
                return ac.cmp(&bc);
            }
            i += 1;
            j += 1;
        }
        while i < a.len() && a[i] == b'0' {
            i += 1;
        }
        while j < b.len() && b[j] == b'0' {
            j += 1;
        }
        while i < a.len() && a[i].is_ascii_digit() && j < b.len() && b[j].is_ascii_digit() {
            if first_diff == 0 {
                first_diff = a[i] as i32 - b[j] as i32;
            }
            i += 1;
            j += 1;
        }
        if i < a.len() && a[i].is_ascii_digit() {
            return Ordering::Greater;
        }
        if j < b.len() && b[j].is_ascii_digit() {
            return Ordering::Less;
        }
        if first_diff != 0 {
            return first_diff.cmp(&0);
        }
    }
    Ordering::Equal
}

fn dpkg_split(v: &str) -> (u64, &str, &str) {
    let (epoch, rest) = match v.split_once(':') {
        Some((e, r)) if !e.is_empty() && e.bytes().all(|c| c.is_ascii_digit()) => (e.parse().unwrap_or(0), r),
        _ => (0, v),
    };
    match rest.rsplit_once('-') {
        Some((u, r)) => (epoch, u, r),
        None => (epoch, rest, ""),
    }
}

/// Debian version comparison (`dpkg --compare-versions`): epoch, upstream, revision; `~` sorts before everything
pub fn dpkg_cmp(a: &str, b: &str) -> Ordering {
    let (ea, ua, ra) = dpkg_split(a.trim());
    let (eb, ub, rb) = dpkg_split(b.trim());
    ea.cmp(&eb).then_with(|| verrevcmp(ua.as_bytes(), ub.as_bytes())).then_with(|| verrevcmp(ra.as_bytes(), rb.as_bytes()))
}

/// RPM version comparison (`rpmvercmp`): alternating digit/letter segments, `~` before, `^` after the end
pub fn rpm_vercmp(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0usize, 0usize);
    let sep = |c: u8| !c.is_ascii_alphanumeric() && c != b'~' && c != b'^';
    loop {
        while i < a.len() && sep(a[i]) {
            i += 1;
        }
        while j < b.len() && sep(b[j]) {
            j += 1;
        }
        let (ta, tb) = (a.get(i) == Some(&b'~'), b.get(j) == Some(&b'~'));
        if ta || tb {
            if !ta {
                return Ordering::Greater;
            }
            if !tb {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }
        let (ca, cb) = (a.get(i) == Some(&b'^'), b.get(j) == Some(&b'^'));
        if ca || cb {
            if i >= a.len() {
                return Ordering::Less;
            }
            if j >= b.len() {
                return Ordering::Greater;
            }
            if !ca {
                return Ordering::Greater;
            }
            if !cb {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }
        if i >= a.len() || j >= b.len() {
            break;
        }
        let numeric = a[i].is_ascii_digit();
        let (si, sj) = (i, j);
        if numeric {
            while i < a.len() && a[i].is_ascii_digit() {
                i += 1;
            }
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
        } else {
            while i < a.len() && a[i].is_ascii_alphabetic() {
                i += 1;
            }
            while j < b.len() && b[j].is_ascii_alphabetic() {
                j += 1;
            }
        }
        let (sa, sb) = (&a[si..i], &b[sj..j]);
        if sb.is_empty() {
            // different kinds: a numeric segment is newer than an alphabetic one
            return if numeric { Ordering::Greater } else { Ordering::Less };
        }
        if numeric {
            let (ta, tb) = (trim_zero(sa), trim_zero(sb));
            let o = ta.len().cmp(&tb.len()).then_with(|| ta.cmp(tb));
            if o != Ordering::Equal {
                return o;
            }
        } else {
            let o = sa.cmp(sb);
            if o != Ordering::Equal {
                return o;
            }
        }
    }
    match (i >= a.len(), j >= b.len()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Less,
        _ => Ordering::Greater,
    }
}

fn trim_zero(s: &[u8]) -> &[u8] {
    let n = s.iter().take_while(|c| **c == b'0').count();
    &s[n..]
}

/// `epoch:version-release` of RPM (epoch 0 is not written): comparison with epoch first
pub fn rpm_evr_cmp(a: (u64, &str), b: (u64, &str)) -> Ordering {
    a.0.cmp(&b.0).then_with(|| rpm_vercmp(a.1, b.1))
}

// ---------------------------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------------------------

fn join(root: &str, p: &str) -> String {
    format!("{}{}", root.trim_end_matches('/'), p)
}

fn mtime(p: &str) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

fn mtime_secs(p: &str) -> u64 {
    mtime(p).and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0)
}

fn age_secs(t: SystemTime) -> u64 {
    SystemTime::now().duration_since(t).map(|d| d.as_secs()).unwrap_or(0)
}

fn file_stamp(p: &str) -> String {
    match std::fs::metadata(p) {
        Ok(m) => format!("{}:{}:{}", p, m.len(), m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0)),
        Err(_) => format!("{p}:-"),
    }
}

fn is_kernel_pkg(name: &str) -> bool {
    name.starts_with("linux-image-")
        || name == "linux-image-amd64"
        || name == "linux-image-arm64"
        || name.starts_with("linux-generic")
        || name.starts_with("linux-signed-image")
        || name == "kernel"
        || name.starts_with("kernel-core")
        || name == "kernel-uek"
        || name.starts_with("kernel-uek-core")
        || name.starts_with("kernel-rt")
}

fn reboot_hint(name: &str) -> bool {
    is_kernel_pkg(name)
        || matches!(name, "libc6" | "libc-bin" | "glibc" | "glibc-common" | "systemd" | "systemd-libs" | "udev" | "dbus" | "dbus-daemon" | "dbus-broker" | "linux-firmware" | "microcode_ctl" | "intel-microcode" | "amd64-microcode")
}

// ---------------------------------------------------------------------------------------------------------------
// apt
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Inst {
    ver: String,
    src: String,
    held: bool,
}

/// installed binary packages: (name, arch) → version, source, hold flag
fn dpkg_installed(status: &str) -> HashMap<(String, String), Inst> {
    let mut m = HashMap::new();
    for block in status.split("\n\n") {
        let (mut name, mut arch, mut ver, mut src, mut st) = ("", "", "", "", "");
        for l in block.lines() {
            if let Some(v) = l.strip_prefix("Package: ") {
                name = v.trim();
            } else if let Some(v) = l.strip_prefix("Architecture: ") {
                arch = v.trim();
            } else if let Some(v) = l.strip_prefix("Version: ") {
                ver = v.trim();
            } else if let Some(v) = l.strip_prefix("Source: ") {
                src = v.split(' ').next().unwrap_or("").trim();
            } else if let Some(v) = l.strip_prefix("Status: ") {
                st = v.trim();
            }
        }
        if name.is_empty() || ver.is_empty() || !st.ends_with(" installed") {
            continue;
        }
        let src = if src == name { "" } else { src };
        m.insert((name.to_string(), arch.to_string()), Inst { ver: ver.to_string(), src: src.to_string(), held: st.starts_with("hold ") });
    }
    m
}

/// File name of an index → (suite, security?) – `host_path_dists_<suite>_<component>_binary-<arch>_Packages`
fn index_suite(file: &str) -> Option<(String, String)> {
    let stem = file.strip_suffix(".gz").or_else(|| file.strip_suffix(".lz4")).unwrap_or(file).strip_suffix("_Packages")?;
    let (head, _arch) = stem.rsplit_once("_binary-")?;
    let (head, _comp) = head.rsplit_once('_')?;
    let (prefix, suite) = head.split_once("_dists_")?;
    Some((prefix.to_string(), suite.to_string()))
}

/// Header fields of an apt `Release`/`InRelease` file that decide the pin priority
#[derive(Debug, Default, Clone)]
struct Rel {
    origin: String,
    label: String,
    suite: String,
    codename: String,
    version: String,
    not_automatic: bool,
    but_automatic_upgrades: bool,
}

impl Rel {
    /// apt's default priority of a source: 500; `NotAutomatic: yes` gives 1; plus `ButAutomaticUpgrades: yes` gives 100
    fn default_prio(&self) -> i32 {
        match (self.not_automatic, self.but_automatic_upgrades) {
            (true, true) => 100,
            (true, false) => 1,
            _ => 500,
        }
    }
}

/// Read the header of the suite's `InRelease`/`Release` (nothing else is read: no hash lists, no signature check)
fn read_release(dir: &str, prefix: &str, suite: &str) -> Rel {
    let mut r = Rel::default();
    for ext in ["InRelease", "Release"] {
        let p = format!("{dir}/{prefix}_dists_{suite}_{ext}");
        let Ok(f) = std::fs::File::open(&p) else { continue };
        let mut s = Vec::new();
        let _ = f.take(64 << 10).read_to_end(&mut s);
        let s = String::from_utf8_lossy(&s);
        for l in s.lines() {
            if l.starts_with("MD5Sum:") || l.starts_with("SHA256:") || l.starts_with("SHA1:") || l.starts_with("SHA512:") {
                break;
            }
            let Some((k, v)) = l.split_once(':') else { continue };
            let v = v.trim();
            match k {
                "Origin" => r.origin = v.into(),
                "Label" => r.label = v.into(),
                "Suite" => r.suite = v.into(),
                "Codename" => r.codename = v.into(),
                "Version" => r.version = v.into(),
                "NotAutomatic" => r.not_automatic = v.eq_ignore_ascii_case("yes"),
                "ButAutomaticUpgrades" => r.but_automatic_upgrades = v.eq_ignore_ascii_case("yes"),
                _ => {}
            }
        }
        break;
    }
    r
}

/// shell-style match with `*` and `?` (apt's package and release patterns)
fn glob(pat: &[u8], s: &[u8]) -> bool {
    match pat.split_first() {
        None => s.is_empty(),
        Some((b'*', rest)) => (0..=s.len()).any(|i| glob(rest, &s[i..])),
        Some((b'?', rest)) => !s.is_empty() && glob(rest, &s[1..]),
        Some((c, rest)) => s.first() == Some(c) && glob(rest, &s[1..]),
    }
}

#[derive(Debug, Clone)]
enum PinWhat {
    /// `Pin: release a=...,n=...,o=...,l=...,v=...` (all given keys must match)
    Release(Vec<(char, String)>),
    /// `Pin: version <glob>`
    Version(String),
}

#[derive(Debug, Clone)]
struct PinRule {
    pkgs: Vec<String>,
    what: PinWhat,
    prio: i32,
}

/// The simple part of `/etc/apt/preferences(.d)` and `APT::Default-Release`. Everything that is not understood
/// (regex package names, `origin` pins, component/architecture keys, priorities above 1000 = downgrade) sets `ignored`:
/// the numbers then follow the default priorities and the inventory says so (`pins_ignored`) instead of guessing.
#[derive(Debug, Default)]
struct Pins {
    rules: Vec<PinRule>,
    ignored: bool,
}

fn is_pref_file(n: &str) -> bool {
    if n.starts_with('.') || n.ends_with('~') {
        return false;
    }
    match n.rsplit_once('.') {
        None => true,
        Some((_, ext)) => ext == "pref",
    }
}

fn parse_pin_stanza(st: &[(String, String)], pins: &mut Pins) {
    let get = |k: &str| st.iter().find(|(a, _)| a.eq_ignore_ascii_case(k)).map(|(_, v)| v.as_str());
    let (Some(pkg), Some(pin), Some(prio)) = (get("Package"), get("Pin"), get("Pin-Priority")) else {
        pins.ignored = true;
        return;
    };
    let Ok(prio) = prio.trim().parse::<i32>() else {
        pins.ignored = true;
        return;
    };
    if prio > 1000 {
        // allows downgrades: not modelled
        pins.ignored = true;
    }
    let pkgs: Vec<String> = pkg.split_whitespace().map(|x| x.to_string()).collect();
    if pkgs.is_empty() || pkgs.iter().any(|x| x.starts_with('/')) {
        pins.ignored = true;
        return;
    }
    let pin = pin.trim();
    let what = if let Some(r) = pin.strip_prefix("release ").or_else(|| pin.strip_prefix("release\t")) {
        let mut keys = Vec::new();
        for kv in r.split(',') {
            let Some((k, v)) = kv.split_once('=') else {
                pins.ignored = true;
                return;
            };
            let k = k.trim();
            let v = v.trim().trim_matches('"');
            match k {
                "a" | "n" | "o" | "l" | "v" if !v.is_empty() => keys.push((k.chars().next().unwrap_or('a'), v.to_string())),
                _ => {
                    pins.ignored = true;
                    return;
                }
            }
        }
        if keys.is_empty() {
            pins.ignored = true;
            return;
        }
        PinWhat::Release(keys)
    } else if let Some(v) = pin.strip_prefix("version ") {
        PinWhat::Version(v.trim().to_string())
    } else {
        pins.ignored = true;
        return;
    };
    pins.rules.push(PinRule { pkgs, what, prio });
}

fn read_small(path: &str) -> Result<String, std::io::ErrorKind> {
    let h = std::fs::File::open(path).map_err(|e| e.kind())?;
    let mut b = Vec::new();
    let _ = h.take(1 << 20).read_to_end(&mut b);
    Ok(String::from_utf8_lossy(&b).into_owned())
}

fn list_dir_sorted(dir: &str, keep: fn(&str) -> bool) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut v: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| keep(n)).collect();
    v.sort();
    v.into_iter().map(|n| format!("{dir}/{n}")).collect()
}

fn load_pins(root: &str) -> Pins {
    let mut pins = Pins::default();
    let mut files = vec![join(root, "/etc/apt/preferences")];
    files.extend(list_dir_sorted(&join(root, "/etc/apt/preferences.d"), is_pref_file));
    for f in files {
        let s = match read_small(&f) {
            Ok(s) => s,
            Err(std::io::ErrorKind::NotFound) => continue,
            Err(_) => {
                pins.ignored = true;
                continue;
            }
        };
        let mut st: Vec<(String, String)> = Vec::new();
        for l in s.lines().chain(std::iter::once("")) {
            if l.trim().is_empty() {
                if !st.is_empty() {
                    parse_pin_stanza(&st, &mut pins);
                    st.clear();
                }
            } else if l.starts_with('#') {
                continue;
            } else if let Some((k, v)) = l.split_once(':') {
                st.push((k.trim().to_string(), v.trim().to_string()));
            } else {
                // continuation line or garbage: not a simple stanza
                pins.ignored = true;
            }
        }
    }
    // APT::Default-Release "x": priority 990 for the release named x (archive, codename or version)
    let mut confs = vec![join(root, "/etc/apt/apt.conf")];
    confs.extend(list_dir_sorted(&join(root, "/etc/apt/apt.conf.d"), |n| !n.starts_with('.') && !n.ends_with('~')));
    for f in confs {
        let Ok(s) = read_small(&f) else { continue };
        for l in s.lines() {
            let t = l.trim_start();
            if t.starts_with("//") || t.starts_with('#') || !t.contains("Default-Release") {
                continue;
            }
            let x = t.split_once('"').and_then(|(_, r)| r.split_once('"')).map(|(v, _)| v.trim().to_string()).unwrap_or_default();
            if x.is_empty() || t.contains("/*") {
                pins.ignored = true;
                continue;
            }
            for k in ['a', 'n', 'v'] {
                pins.rules.push(PinRule { pkgs: vec!["*".into()], what: PinWhat::Release(vec![(k, x.clone())]), prio: 990 });
            }
        }
    }
    pins
}

impl Pins {
    fn release_matches(keys: &[(char, String)], r: &Rel) -> bool {
        keys.iter().all(|(k, v)| match k {
            'a' => glob(v.as_bytes(), r.suite.as_bytes()),
            'n' => glob(v.as_bytes(), r.codename.as_bytes()),
            'o' => glob(v.as_bytes(), r.origin.as_bytes()),
            'l' => glob(v.as_bytes(), r.label.as_bytes()),
            // apt compares the release version as a prefix (`v=12` matches 12.5)
            'v' => !r.version.is_empty() && r.version.starts_with(v.trim_end_matches('*')),
            _ => false,
        })
    }

    fn version_pin(&self, name: &str, ver: &str) -> Option<i32> {
        self.rules.iter().find_map(|r| match &r.what {
            PinWhat::Version(g) if r.pkgs.iter().any(|p| glob(p.as_bytes(), name.as_bytes())) && glob(g.as_bytes(), ver.as_bytes()) => Some(r.prio),
            _ => None,
        })
    }

    /// Priority of version `ver` of package `name` from the source with header `rel` (default priority `base`).
    /// Order as in apt: a version pin first, then pins naming the package, then `Package: *`, then the source's default.
    fn prio(&self, name: &str, ver: &str, rel: &Rel, base: i32) -> i32 {
        if self.rules.is_empty() {
            return base;
        }
        if let Some(p) = self.version_pin(name, ver) {
            return p;
        }
        let named = |r: &PinRule| r.pkgs.iter().any(|p| p != "*" && glob(p.as_bytes(), name.as_bytes()));
        let star = |r: &PinRule| r.pkgs.iter().any(|p| p == "*");
        for want_named in [true, false] {
            for r in &self.rules {
                if let PinWhat::Release(k) = &r.what {
                    if (if want_named { named(r) } else { star(r) }) && Self::release_matches(k, rel) {
                        return r.prio;
                    }
                }
            }
        }
        base
    }
}

/// A source (one Release) as seen by the scanner
struct Src<'a> {
    rel: &'a Rel,
    base: i32,
    pins: &'a Pins,
}

struct Cand {
    ver: String,
    prio: i32,
    security: bool,
    suite: String,
    src: String,
}

/// Highest priority of a source that carries the installed version itself, per package
type InstPrio = HashMap<(String, String), i32>;

/// Read one Packages file and note, for installed packages, the candidate by apt's rule (pkgPolicy::GetCandidateVer):
/// of all versions the one with the highest pin priority, on a tie the higher version. The installed version has
/// priority 100 (dpkg status) or that of a source that carries it, whichever is higher; a newer version wins against it
/// when its priority is at least as high. So `bookworm-backports` (100) never beats a version from `bookworm` (500)
/// and a `NotAutomatic` source (1) never beats the installed one.
#[allow(clippy::too_many_arguments)]
fn scan_packages(
    path: &str,
    comp: Comp,
    suite: &str,
    security: bool,
    srcinfo: &Src,
    inst: &HashMap<(String, String), Inst>,
    best: &mut HashMap<(String, String), Cand>,
    inst_prio: &mut InstPrio,
    deadline: Instant,
) -> Result<(), &'static str> {
    let f = std::fs::File::open(path).map_err(|_| "unreadable")?;
    let mut rd: Box<dyn BufRead> = match comp {
        Comp::Gz => Box::new(BufReader::with_capacity(256 << 10, flate2::read::GzDecoder::new(f))),
        Comp::Lz4 => Box::new(BufReader::with_capacity(256 << 10, crate::lz4::Lz4Reader::new(BufReader::with_capacity(64 << 10, f)))),
        Comp::Plain => Box::new(BufReader::with_capacity(256 << 10, f)),
    };
    let (mut name, mut arch, mut ver, mut src) = (String::new(), String::new(), String::new(), String::new());
    let mut line = Vec::with_capacity(256);
    let mut n = 0u32;
    let mut flush = |name: &mut String, arch: &mut String, ver: &mut String, src: &mut String| {
        if !name.is_empty() && !ver.is_empty() {
            if let Some(i) = inst.get(&(name.clone(), arch.clone())) {
                let ord = dpkg_cmp(ver, &i.ver);
                if ord != Ordering::Less {
                    let prio = srcinfo.pins.prio(name, ver, srcinfo.rel, srcinfo.base);
                    let key = (name.clone(), arch.clone());
                    if ord == Ordering::Equal {
                        let e = inst_prio.entry(key).or_insert(0);
                        *e = (*e).max(prio);
                    } else if prio > 0 {
                        match best.get_mut(&key) {
                            Some(c) => match prio.cmp(&c.prio).then_with(|| dpkg_cmp(ver, &c.ver)) {
                                Ordering::Greater => *c = Cand { ver: ver.clone(), prio, security, suite: suite.into(), src: src.clone() },
                                Ordering::Equal => {
                                    if security && !c.security {
                                        c.security = true;
                                        c.suite = suite.into();
                                    }
                                }
                                Ordering::Less => {}
                            },
                            None => {
                                best.insert(key, Cand { ver: ver.clone(), prio, security, suite: suite.into(), src: src.clone() });
                            }
                        }
                    }
                }
            }
        }
        name.clear();
        arch.clear();
        ver.clear();
        src.clear();
    };
    loop {
        line.clear();
        // a single line is never longer than a few kB in a real index; the limit stops a damaged file
        let r = rd.by_ref().take(1 << 20).read_until(b'\n', &mut line).map_err(|_| "unreadable")?;
        if r == 0 {
            break;
        }
        n += 1;
        if n % 256 == 0 && Instant::now() > deadline {
            return Err("timeout");
        }
        if line == b"\n" || line == b"\r\n" {
            flush(&mut name, &mut arch, &mut ver, &mut src);
            continue;
        }
        match line[0] {
            b'P' if line.starts_with(b"Package: ") => name = String::from_utf8_lossy(&line[9..]).trim().to_string(),
            b'V' if line.starts_with(b"Version: ") => ver = String::from_utf8_lossy(&line[9..]).trim().to_string(),
            b'A' if line.starts_with(b"Architecture: ") => arch = String::from_utf8_lossy(&line[14..]).trim().to_string(),
            b'S' if line.starts_with(b"Source: ") => src = String::from_utf8_lossy(&line[8..]).split(' ').next().unwrap_or("").trim().to_string(),
            _ => {}
        }
    }
    flush(&mut name, &mut arch, &mut ver, &mut src);
    Ok(())
}

/// How an index file is stored (apt keeps what it downloaded: plain, `.gz`, on Ubuntu mostly `.lz4`)
#[derive(Clone, Copy, Debug, PartialEq)]
enum Comp {
    Plain,
    Gz,
    Lz4,
}

/// Index files of apt: (path, compression, suite, prefix)
fn apt_index_files(lists: &str) -> (Vec<(String, Comp, String, String)>, bool) {
    let mut out = Vec::new();
    let mut compressed_other = false;
    let Ok(rd) = std::fs::read_dir(lists) else { return (out, false) };
    let mut names: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    for n in names {
        if n.ends_with("_Packages") || n.ends_with("_Packages.gz") || n.ends_with("_Packages.lz4") {
            if let Some((prefix, suite)) = index_suite(&n) {
                let comp = if n.ends_with(".gz") { Comp::Gz } else if n.ends_with(".lz4") { Comp::Lz4 } else { Comp::Plain };
                out.push((format!("{lists}/{n}"), comp, suite, prefix));
            }
        } else if n.contains("_Packages.") && (n.ends_with(".xz") || n.ends_with(".bz2") || n.ends_with(".zst")) {
            compressed_other = true;
        }
    }
    (out, compressed_other)
}

fn auto_updates_apt(root: &str) -> bool {
    for p in ["/etc/apt/apt.conf.d/20auto-upgrades", "/etc/apt/apt.conf.d/10periodic"] {
        if let Ok(s) = std::fs::read_to_string(join(root, p)) {
            if s.lines().any(|l| l.contains("Unattended-Upgrade") && l.contains("\"1\"") && !l.trim_start().starts_with("//")) {
                return true;
            }
        }
    }
    false
}

fn collect_apt(root: &str, deadline: Instant) -> Updates {
    let mut u = Updates { manager: "apt".into(), method: "apt_lists".into(), coverage: "all".into(), ..Default::default() };
    u.auto_updates = auto_updates_apt(root);
    let status = match std::fs::read(join(root, "/var/lib/dpkg/status")) {
        Ok(b) if b.len() < (256 << 20) => String::from_utf8_lossy(&b).into_owned(),
        Ok(_) => return Updates::unavailable("apt", "too_large"),
        Err(_) => return Updates::unavailable("apt", "unreadable"),
    };
    let inst = dpkg_installed(&status);
    let lists = join(root, "/var/lib/apt/lists");
    let (files, compressed_other) = apt_index_files(&lists);
    if files.is_empty() {
        return Updates::unavailable("apt", if compressed_other { "compressed_index" } else { "no_index" });
    }
    let mut best: HashMap<(String, String), Cand> = HashMap::new();
    let mut bytes = 0u64;
    let mut newest = 0u64;
    let mut reason = "";
    let mut read_any = false;
    let pins = load_pins(root);
    u.pins_ignored = pins.ignored;
    let mut inst_prio: InstPrio = HashMap::new();
    let mut seen_release: BTreeMap<(String, String), Rel> = BTreeMap::new();
    for (path, comp, suite, prefix) in &files {
        let rel = seen_release.entry((prefix.clone(), suite.clone())).or_insert_with(|| read_release(&lists, prefix, suite)).clone();
        let base = rel.default_prio();
        // a NotAutomatic source (priority 1) can never beat the installed version (at least 100): not even read
        // (with pins in effect it might be raised, then it is read)
        if base < 100 && pins.rules.is_empty() {
            continue;
        }
        let srcinfo = Src { rel: &rel, base, pins: &pins };
        let sz = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        bytes += sz;
        u.read_bytes = bytes;
        if bytes > MAX_INDEX_BYTES {
            reason = "too_large";
            break;
        }
        let security = path.contains("security") || suite.ends_with("-security") || (suite.ends_with("_updates") && prefix.contains("security"));
        match scan_packages(path, *comp, suite, security, &srcinfo, &inst, &mut best, &mut inst_prio, deadline) {
            Ok(()) => {
                read_any = true;
                newest = newest.max(mtime_secs(path));
            }
            Err(r) => {
                reason = r;
                if r == "timeout" {
                    break;
                }
            }
        }
    }
    if !read_any {
        return Updates::unavailable("apt", if reason.is_empty() { "no_index" } else { reason });
    }
    // the host's last successful `apt update`, if it keeps the stamp
    let stamp = mtime_secs(&join(root, "/var/lib/apt/periodic/update-success-stamp"));
    let fresh = newest.max(stamp).max(mtime_secs(&lists));
    if fresh > 0 {
        u.index_age_s = Some(age_secs(UNIX_EPOCH + Duration::from_secs(fresh)));
    }
    for ((name, arch), c) in best {
        let i = &inst[&(name.clone(), arch.clone())];
        // the installed version: priority 100 (dpkg status) or that of a source carrying it; a newer version only wins
        // with at least this priority
        let p_inst = pins.version_pin(&name, &i.ver).unwrap_or_else(|| inst_prio.get(&(name.clone(), arch.clone())).copied().unwrap_or(0).max(100));
        if c.prio < p_inst {
            continue;
        }
        if i.held {
            u.held += 1;
            continue;
        }
        let src = if c.src.is_empty() || c.src == name { i.src.clone() } else { c.src.clone() };
        u.pending.push(Pending {
            kernel: is_kernel_pkg(&name),
            reboot_hint: reboot_hint(&name),
            installed: i.ver.clone(),
            candidate: c.ver,
            security: c.security,
            origin: c.suite,
            src,
            name,
            arch,
            ..Default::default()
        });
    }
    u.status = if reason.is_empty() { "ok".into() } else { "partial".into() };
    u.reason = reason.into();
    finish(&mut u);
    u
}

/// Sort (security and kernel first), count, cut
fn finish(u: &mut Updates) {
    u.pending.sort_by(|a, b| b.security.cmp(&a.security).then(b.kernel.cmp(&a.kernel)).then(a.name.cmp(&b.name)).then(a.arch.cmp(&b.arch)));
    u.total = u.pending.len() as u32;
    u.security = u.pending.iter().filter(|p| p.security).count() as u32;
    if u.pending.len() > MAX_PENDING {
        u.pending.truncate(MAX_PENDING);
        u.truncated = true;
    }
}

// ---------------------------------------------------------------------------------------------------------------
// dnf / yum (RPM family)
// ---------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq)]
pub struct AdvPkg {
    pub name: String,
    pub arch: String,
    pub epoch: u64,
    pub evr: String,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Advisory {
    pub id: String,
    /// security | bugfix | enhancement | newpackage
    pub kind: String,
    pub severity: String,
    pub cves: Vec<String>,
    pub pkgs: Vec<AdvPkg>,
}

fn attr<'a>(tag: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!(" {key}=\"");
    let s = tag.find(&pat)? + pat.len();
    let e = tag[s..].find('"')?;
    Some(&tag[s..s + e])
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

/// `updateinfo.xml` of a dnf/yum repository (streaming-friendly text scan, no XML library)
pub fn parse_updateinfo(xml: &str) -> Vec<Advisory> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(s) = rest.find("<update ") {
        let body = &rest[s..];
        let end = body.find("</update>").unwrap_or(body.len());
        let blk = &body[..end];
        rest = &body[end.min(body.len())..];
        let head_end = blk.find('>').unwrap_or(blk.len());
        let head = &blk[..head_end];
        let mut a = Advisory { kind: attr(head, "type").unwrap_or("").to_string(), ..Default::default() };
        if let Some(i) = blk.find("<id>") {
            if let Some(j) = blk[i + 4..].find("</id>") {
                a.id = xml_unescape(blk[i + 4..i + 4 + j].trim());
            }
        }
        if let Some(i) = blk.find("<severity>") {
            if let Some(j) = blk[i + 10..].find("</severity>") {
                a.severity = xml_unescape(blk[i + 10..i + 10 + j].trim());
            }
        }
        let mut r = blk;
        while let Some(i) = r.find("<reference ") {
            let t = &r[i..];
            let te = t.find('>').unwrap_or(t.len());
            let tag = &t[..te];
            if attr(tag, "type") == Some("cve") {
                if let Some(id) = attr(tag, "id") {
                    if id.starts_with("CVE-") && id.len() < 32 && !a.cves.iter().any(|c| c == id) && a.cves.len() < 40 {
                        a.cves.push(id.to_string());
                    }
                }
            }
            r = &t[te.min(t.len())..];
        }
        let mut r = blk;
        while let Some(i) = r.find("<package ") {
            let t = &r[i..];
            let te = t.find('>').unwrap_or(t.len());
            let tag = &t[..te];
            if let (Some(name), Some(ver)) = (attr(tag, "name"), attr(tag, "version")) {
                let rel = attr(tag, "release").unwrap_or("");
                a.pkgs.push(AdvPkg {
                    name: name.to_string(),
                    arch: attr(tag, "arch").unwrap_or("").to_string(),
                    epoch: attr(tag, "epoch").and_then(|e| e.parse().ok()).unwrap_or(0),
                    evr: if rel.is_empty() { ver.to_string() } else { format!("{ver}-{rel}") },
                });
            }
            r = &t[te.min(t.len())..];
        }
        if !a.pkgs.is_empty() {
            out.push(a);
        }
    }
    out
}

/// installed RPMs: (name, arch) → (epoch, version-release, source package name)
pub type RpmInst = HashMap<(String, String), (u64, String, String)>;

/// Output of `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n'` → highest version per
/// (name, arch) (several kernels may be installed side by side: the newest counts)
pub fn parse_rpm_installed(s: &str) -> RpmInst {
    let mut m: RpmInst = HashMap::new();
    for l in s.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        if f.len() < 4 || f[0].is_empty() {
            continue;
        }
        let ep: u64 = f[1].parse().unwrap_or(0);
        let key = (f[0].to_string(), f[3].to_string());
        // name-version-release.src.rpm → name ("(none)": no source package known)
        let src = f.get(4).filter(|x| **x != "(none)").map(|x| x.trim_end_matches(".src.rpm").rsplitn(3, '-').nth(2).unwrap_or("").to_string()).unwrap_or_default();
        let src = if src == f[0] { String::new() } else { src };
        match m.get(&key) {
            Some((e, v, _)) if rpm_evr_cmp((*e, v), (ep, f[2])) != Ordering::Less => {}
            _ => {
                m.insert(key, (ep, f[2].to_string(), src));
            }
        }
    }
    m
}

/// advisories → pending updates for the given installed packages
pub fn pending_from_advisories(advs: &[Advisory], inst: &RpmInst) -> Vec<Pending> {
    let mut best: BTreeMap<(String, String), (u64, String, bool, Vec<String>, Vec<String>, String, String)> = BTreeMap::new();
    for a in advs {
        let sec = a.kind == "security";
        for p in &a.pkgs {
            let Some((ie, iv, _)) = inst.get(&(p.name.clone(), p.arch.clone())) else { continue };
            if rpm_evr_cmp((p.epoch, &p.evr), (*ie, iv)) != Ordering::Greater {
                continue;
            }
            let e = best.entry((p.name.clone(), p.arch.clone())).or_insert((p.epoch, p.evr.clone(), false, vec![], vec![], String::new(), String::new()));
            match rpm_evr_cmp((p.epoch, &p.evr), (e.0, &e.1)) {
                Ordering::Greater => {
                    // a newer candidate replaces the older one; what the older one fixed is fixed by the newer one too
                    e.0 = p.epoch;
                    e.1 = p.evr.clone();
                }
                _ => {}
            }
            // every advisory newer than the installed version is part of this update (cumulative)
            e.2 |= sec;
            for c in &a.cves {
                if !e.3.contains(c) && e.3.len() < 12 {
                    e.3.push(c.clone());
                }
            }
            if !a.id.is_empty() && !e.4.contains(&a.id) && e.4.len() < 6 {
                e.4.push(a.id.clone());
            }
            if sec && (e.5.is_empty() || sev_rank(&a.severity) > sev_rank(&e.5)) {
                e.5 = a.severity.clone();
            }
            if e.6.is_empty() || sec {
                e.6 = a.kind.clone();
            }
        }
    }
    best.into_iter()
        .map(|((name, arch), (ep, evr, sec, cves, advs, sev, kind))| {
            let (inst_v, src) = inst.get(&(name.clone(), arch.clone())).map(|(e, v, s)| (if *e == 0 { v.clone() } else { format!("{e}:{v}") }, s.clone())).unwrap_or_default();
            Pending {
                kernel: is_kernel_pkg(&name),
                reboot_hint: reboot_hint(&name),
                installed: inst_v,
                candidate: if ep == 0 { evr } else { format!("{ep}:{evr}") },
                security: sec,
                origin: kind,
                cves,
                advisories: advs,
                severity: sev,
                src,
                name,
                arch,
                ..Default::default()
            }
        })
        .collect()
}

fn sev_rank(s: &str) -> u8 {
    match s.to_ascii_lowercase().as_str() {
        "critical" => 4,
        "important" => 3,
        "moderate" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn updateinfo_files(root: &str) -> Vec<String> {
    let mut out = Vec::new();
    for base in ["/var/cache/dnf", "/var/cache/libdnf5", "/var/cache/yum"] {
        let b = join(root, base);
        let Ok(rd) = std::fs::read_dir(&b) else { continue };
        for e in rd.flatten() {
            // dnf: <repo>-<id>/repodata/…; yum: <arch>/<releasever>/<repo>/…
            let mut dirs = vec![e.path().join("repodata")];
            if let Ok(rd2) = std::fs::read_dir(e.path()) {
                for e2 in rd2.flatten() {
                    dirs.push(e2.path().join("repodata"));
                    if let Ok(rd3) = std::fs::read_dir(e2.path()) {
                        for e3 in rd3.flatten().take(64) {
                            dirs.push(e3.path().join("repodata"));
                        }
                    }
                }
            }
            for d in dirs {
                let Ok(rd) = std::fs::read_dir(&d) else { continue };
                for f in rd.flatten() {
                    let n = f.file_name().to_string_lossy().into_owned();
                    if n.contains("updateinfo.xml") {
                        out.push(f.path().to_string_lossy().into_owned());
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn read_updateinfo(path: &str) -> Result<String, &'static str> {
    let f = std::fs::File::open(path).map_err(|_| "unreadable")?;
    let mut s = String::new();
    // 400 MB of decompressed text at most (real files: a few MB)
    let lim = 400u64 << 20;
    if path.ends_with(".xml.gz") || path.ends_with(".gz") {
        flate2::read::GzDecoder::new(f).take(lim).read_to_string(&mut s).map_err(|_| "unreadable")?;
    } else if path.ends_with(".xml") {
        f.take(lim).read_to_string(&mut s).map_err(|_| "unreadable")?;
    } else {
        return Err("compressed_index");
    }
    Ok(s)
}

fn rpm_db_stamp(root: &str) -> String {
    let mut s = String::new();
    for d in ["/var/lib/rpm", "/usr/lib/sysimage/rpm"] {
        for f in ["rpmdb.sqlite", "rpmdb.sqlite-wal", "Packages", "Packages.db"] {
            s.push_str(&file_stamp(&join(root, &format!("{d}/{f}"))));
            s.push(';');
        }
    }
    s
}

fn collect_rpm(root: &str, manager: &str, deadline: Instant) -> Updates {
    let mut u = Updates { manager: manager.into(), method: "updateinfo".into(), coverage: "advisories".into(), ..Default::default() };
    u.auto_updates = Path::new(&join(root, "/etc/dnf/automatic.conf")).exists() && dnf_automatic_enabled(root)
        || Path::new(&join(root, "/etc/yum/yum-cron.conf")).exists() && yum_cron_enabled(root);
    let files = updateinfo_files(root);
    if files.is_empty() {
        let mut v = Updates::unavailable(manager, "no_metadata");
        v.auto_updates = u.auto_updates;
        return v;
    }
    if !root.is_empty() && root != "/" {
        // test roots: the installed packages come from a file instead of the rpm binary
        return collect_rpm_with(&u, &files, std::fs::read_to_string(join(root, "/rpm-qa.txt")).ok(), deadline);
    }
    if !tyrosd_check::pkg::which("rpm") {
        let mut v = Updates::unavailable(manager, "rpm_missing");
        v.auto_updates = u.auto_updates;
        return v;
    }
    let out = tyrosd_core::cmd::output(
        std::process::Command::new("rpm").args(["-qa", "--qf", "%{NAME}\t%{EPOCHNUM}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n"]),
        Duration::from_secs(60),
        32 << 20,
    );
    let txt = out.filter(|o| o.status.success() && !o.truncated).map(|o| o.text());
    collect_rpm_with(&u, &files, txt, deadline)
}

fn collect_rpm_with(base: &Updates, files: &[String], qa: Option<String>, deadline: Instant) -> Updates {
    let mut u = base.clone();
    let Some(qa) = qa else {
        let mut v = Updates::unavailable(&base.manager, "unreadable");
        v.auto_updates = base.auto_updates;
        return v;
    };
    let inst = parse_rpm_installed(&qa);
    let mut advs = Vec::new();
    let (mut read_any, mut reason) = (false, "");
    let mut newest = 0u64;
    for f in files {
        if Instant::now() > deadline {
            reason = "timeout";
            break;
        }
        match read_updateinfo(f) {
            Ok(s) => {
                u.read_bytes += s.len() as u64;
                advs.extend(parse_updateinfo(&s));
                read_any = true;
                newest = newest.max(mtime_secs(f));
            }
            Err(r) => reason = r,
        }
    }
    if !read_any {
        let mut v = Updates::unavailable(&base.manager, if reason.is_empty() { "no_metadata" } else { reason });
        v.auto_updates = base.auto_updates;
        return v;
    }
    if newest > 0 {
        u.index_age_s = Some(age_secs(UNIX_EPOCH + Duration::from_secs(newest)));
    }
    u.pending = pending_from_advisories(&advs, &inst);
    u.status = if reason.is_empty() { "ok".into() } else { "partial".into() };
    u.reason = reason.into();
    finish(&mut u);
    u
}

fn dnf_automatic_enabled(root: &str) -> bool {
    // the timer links in /etc/systemd/system/timers.target.wants
    ["dnf-automatic.timer", "dnf-automatic-install.timer", "dnf5-automatic.timer"].iter().any(|t| Path::new(&join(root, &format!("/etc/systemd/system/timers.target.wants/{t}"))).exists())
}

fn yum_cron_enabled(root: &str) -> bool {
    Path::new(&join(root, "/etc/systemd/system/multi-user.target.wants/yum-cron.service")).exists()
}

// ---------------------------------------------------------------------------------------------------------------
// Live patch, reboot packages, manager detection, entry point
// ---------------------------------------------------------------------------------------------------------------

pub fn livepatch(root: &str) -> Livepatch {
    let mut names = Vec::new();
    if let Ok(rd) = std::fs::read_dir(join(root, "/sys/kernel/livepatch")) {
        for e in rd.flatten().take(10) {
            let enabled = std::fs::read_to_string(e.path().join("enabled")).map(|s| s.trim() == "1").unwrap_or(false);
            if enabled {
                names.push(e.file_name().to_string_lossy().chars().take(48).collect());
            }
        }
    }
    names.sort();
    if !names.is_empty() {
        return Livepatch { active: true, kind: "kernel_livepatch".into(), patches: names };
    }
    if Path::new(&join(root, "/proc/kcare")).exists() {
        return Livepatch { active: true, kind: "kcare".into(), patches: vec![] };
    }
    if Path::new(&join(root, "/var/snap/canonical-livepatch/common/machine-token")).exists() && Path::new(&join(root, "/snap/canonical-livepatch")).exists() {
        return Livepatch { active: true, kind: "canonical".into(), patches: vec![] };
    }
    Livepatch { active: false, kind: "none".into(), patches: vec![] }
}

pub fn reboot_pkgs(root: &str) -> Vec<String> {
    let s = std::fs::read_to_string(join(root, "/var/run/reboot-required.pkgs")).or_else(|_| std::fs::read_to_string(join(root, "/run/reboot-required.pkgs"))).unwrap_or_default();
    let set: BTreeSet<String> = s.lines().map(|l| l.trim().chars().take(64).collect::<String>()).filter(|l| !l.is_empty()).collect();
    set.into_iter().take(20).collect()
}

/// Which package manager does the host have? (files only, no program is started)
pub fn manager(root: &str) -> &'static str {
    let ex = |p: &str| Path::new(&join(root, p)).exists();
    if ex("/var/lib/dpkg/status") {
        "apt"
    } else if ex("/lib/apk/db/installed") {
        "apk"
    } else if ex("/var/lib/rpm") || ex("/usr/lib/sysimage/rpm") {
        if ex("/usr/bin/dnf") || ex("/usr/bin/dnf5") || ex("/etc/dnf") {
            "dnf"
        } else if ex("/usr/bin/zypper") {
            "zypper"
        } else {
            "yum"
        }
    } else {
        "none"
    }
}

/// Without cache: read everything now (tests, `tyrosecd inventory`).
pub fn collect_at(root: &str, budget: Duration) -> Updates {
    let deadline = Instant::now() + budget;
    let started = Instant::now();
    let mut u = match manager(root) {
        "apt" => collect_apt(root, deadline),
        m @ ("dnf" | "yum") => collect_rpm(root, m, deadline),
        "none" => Updates::unavailable("none", "no_manager"),
        m => Updates::unavailable(m, "not_supported"),
    };
    u.livepatch = livepatch(root);
    u.reboot_pkgs = reboot_pkgs(root);
    u.scan_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
    u
}

static CACHE: Mutex<Option<(String, Updates)>> = Mutex::new(None);

/// Cache key: only file sizes/timestamps (a few `stat` calls) – the content is parsed only after a change.
fn cache_key(root: &str) -> String {
    let m = manager(root);
    let mut k = format!("{m};");
    match m {
        "apt" => {
            k.push_str(&file_stamp(&join(root, "/var/lib/dpkg/status")));
            k.push_str(&file_stamp(&join(root, "/var/lib/apt/periodic/update-success-stamp")));
            let lists = join(root, "/var/lib/apt/lists");
            let (files, _) = apt_index_files(&lists);
            for (p, _, _, _) in files {
                k.push_str(&file_stamp(&p));
            }
        }
        "dnf" | "yum" => {
            k.push_str(&rpm_db_stamp(root));
            for f in updateinfo_files(root) {
                k.push_str(&file_stamp(&f));
            }
        }
        _ => {}
    }
    // Livepatch, reboot packages and auto-update configuration are cheap and read on every call; a cached
    // pending list never hides them
    k
}

/// The host's pending updates, cached by file timestamps; never panics, never blocks longer than the budget.
pub fn collect() -> Updates {
    let key = cache_key("");
    if let Ok(g) = CACHE.lock() {
        if let Some((k, u)) = g.as_ref() {
            if *k == key {
                let mut u = u.clone();
                u.livepatch = livepatch("");
                u.reboot_pkgs = reboot_pkgs("");
                return u;
            }
        }
    }
    let u = collect_at("", BUDGET);
    if let Ok(mut g) = CACHE.lock() {
        *g = Some((key, u.clone()));
    }
    u
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmp(a: &str, b: &str) -> Ordering {
        dpkg_cmp(a, b)
    }

    #[test]
    fn dpkg_versions() {
        assert_eq!(cmp("1.0", "1.0"), Ordering::Equal);
        assert_eq!(cmp("1.0-1", "1.0-2"), Ordering::Less);
        assert_eq!(cmp("1:0.9", "2.0"), Ordering::Greater);
        assert_eq!(cmp("1.0~rc1", "1.0"), Ordering::Less);
        assert_eq!(cmp("3.0.15-1~deb12u1", "3.0.16-1~deb12u1"), Ordering::Less);
        assert_eq!(cmp("1.10", "1.9"), Ordering::Greater);
        assert_eq!(cmp("1.0+dfsg-1", "1.0-1"), Ordering::Greater);
        assert_eq!(cmp("2.36-9+deb12u3", "2.36-9+deb12u10"), Ordering::Less);
        assert_eq!(cmp("1.0-1ubuntu0.1", "1.0-1"), Ordering::Greater);
        assert_eq!(cmp("1.0a", "1.0"), Ordering::Greater);
    }

    #[test]
    fn rpm_versions() {
        assert_eq!(rpm_vercmp("3.0.7-27.el9", "3.0.7-28.el9"), Ordering::Less);
        assert_eq!(rpm_vercmp("1.0", "1.0"), Ordering::Equal);
        assert_eq!(rpm_vercmp("1.0a", "1.0"), Ordering::Greater);
        assert_eq!(rpm_vercmp("1.0~rc1", "1.0"), Ordering::Less);
        assert_eq!(rpm_vercmp("1.10", "1.9"), Ordering::Greater);
        assert_eq!(rpm_vercmp("5.14.0-362.8.1.el9_3", "5.14.0-427.13.1.el9_4"), Ordering::Less);
        assert_eq!(rpm_vercmp("1.0^git1", "1.0"), Ordering::Greater);
        assert_eq!(rpm_vercmp("2", "a"), Ordering::Greater);
        assert_eq!(rpm_evr_cmp((1, "1.0"), (0, "9.9")), Ordering::Greater);
    }

    #[test]
    fn dpkg_status_parse() {
        let s = "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.15-1\nSource: openssl\n\nPackage: libssl3\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.15-1\nSource: openssl (3.0.15-1)\n\nPackage: gone\nStatus: deinstall ok config-files\nArchitecture: amd64\nVersion: 1\n\nPackage: held\nStatus: hold ok installed\nArchitecture: all\nVersion: 2\n";
        let m = dpkg_installed(s);
        assert_eq!(m.len(), 3);
        assert_eq!(m[&("libssl3".into(), "amd64".into())].src, "openssl");
        assert_eq!(m[&("openssl".into(), "amd64".into())].src, "");
        assert!(m[&("held".into(), "all".into())].held);
    }

    #[test]
    fn index_file_names() {
        let (p, s) = index_suite("deb.debian.org_debian_dists_bookworm-updates_main_binary-amd64_Packages").unwrap();
        assert_eq!((p.as_str(), s.as_str()), ("deb.debian.org_debian", "bookworm-updates"));
        let (_, s) = index_suite("security.debian.org_debian-security_dists_buster_updates_main_binary-amd64_Packages.gz").unwrap();
        assert_eq!(s, "buster_updates");
        assert!(index_suite("foo_Sources").is_none());
    }

    fn write(p: &std::path::Path, s: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, s).unwrap();
    }

    #[test]
    fn apt_end_to_end() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(
            &r.join("var/lib/dpkg/status"),
            "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.15-1~deb12u1\nSource: openssl\n\n\
             Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.36-9+deb12u3\nSource: glibc\n\n\
             Package: curl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 7.88.1-10\n\n\
             Package: bash\nStatus: hold ok installed\nArchitecture: amd64\nVersion: 5.2-1\n\n\
             Package: vim\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2:9.0-1\n\n\
             Package: linux-image-6.1.0-27-amd64\nStatus: install ok installed\nArchitecture: amd64\nVersion: 6.1.115-1\nSource: linux\n",
        );
        let lists = "var/lib/apt/lists";
        write(
            &r.join(format!("{lists}/deb.debian.org_debian_dists_bookworm_main_binary-amd64_Packages")),
            "Package: openssl\nVersion: 3.0.15-1~deb12u1\nArchitecture: amd64\nDescription: x\n\nPackage: libc6\nVersion: 2.36-9+deb12u3\nArchitecture: amd64\n\nPackage: curl\nVersion: 7.88.1-10\nArchitecture: amd64\n",
        );
        write(
            &r.join(format!("{lists}/deb.debian.org_debian_dists_bookworm-updates_main_binary-amd64_Packages")),
            "Package: libc6\nSource: glibc\nVersion: 2.36-9+deb12u4\nArchitecture: amd64\n\nPackage: bash\nVersion: 5.2-2\nArchitecture: amd64\n\nPackage: vim\nVersion: 2:9.0-2\nArchitecture: amd64\n",
        );
        write(
            &r.join(format!("{lists}/security.debian.org_debian-security_dists_bookworm-security_main_binary-amd64_Packages")),
            "Package: openssl\nVersion: 3.0.16-1~deb12u1\nArchitecture: amd64\n\nPackage: libc6\nSource: glibc\nVersion: 2.36-9+deb12u4\nArchitecture: amd64\n\nPackage: linux-image-6.1.0-27-amd64\nSource: linux\nVersion: 6.1.119-1\nArchitecture: amd64\n\nPackage: notinstalled\nVersion: 9\nArchitecture: amd64\n",
        );
        // backports are NotAutomatic: never a candidate
        write(
            &r.join(format!("{lists}/deb.debian.org_debian_dists_bookworm-backports_main_binary-amd64_Packages")),
            "Package: curl\nVersion: 8.9.0-1~bpo12+1\nArchitecture: amd64\n",
        );
        write(&r.join(format!("{lists}/deb.debian.org_debian_dists_bookworm-backports_InRelease")), "Origin: Debian\nSuite: bookworm-backports\nNotAutomatic: yes\nButAutomaticUpgrades: yes\n");
        write(&r.join(format!("{lists}/deb.debian.org_debian_dists_bookworm-backports_Release")), "x");
        write(&r.join("var/run/reboot-required.pkgs"), "linux-image-6.1.0-28-amd64\nlibc6\nlibc6\n");
        let u = collect_at(r.to_str().unwrap(), Duration::from_secs(10));
        assert_eq!(u.manager, "apt");
        assert_eq!(u.status, "ok", "{u:?}");
        let names: Vec<&str> = u.pending.iter().map(|p| p.name.as_str()).collect();
        // bash is held (not listed, counted), curl only has a backport (ButAutomaticUpgrades: yes → candidate!)
        assert!(names.contains(&"openssl") && names.contains(&"libc6") && names.contains(&"vim"));
        assert!(!names.contains(&"bash") && !names.contains(&"notinstalled"));
        assert_eq!(u.held, 1);
        let ssl = u.pending.iter().find(|p| p.name == "openssl").unwrap();
        assert!(ssl.security && ssl.candidate == "3.0.16-1~deb12u1" && ssl.origin == "bookworm-security");
        let libc = u.pending.iter().find(|p| p.name == "libc6").unwrap();
        assert!(libc.security && libc.reboot_hint && libc.src == "glibc");
        let k = u.pending.iter().find(|p| p.name.starts_with("linux-image")).unwrap();
        assert!(k.kernel && k.security && k.src == "linux");
        assert_eq!(u.pending[0].security, true);
        assert_eq!(u.total as usize, u.pending.len());
        assert_eq!(u.reboot_pkgs, vec!["libc6", "linux-image-6.1.0-28-amd64"]);
        assert!(u.index_age_s.is_some());
    }

    #[test]
    fn apt_backports_not_automatic() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(&r.join("var/lib/dpkg/status"), "Package: curl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 7.88.1-10\n");
        let l = "var/lib/apt/lists";
        write(&r.join(format!("{l}/h_debian_dists_bookworm_main_binary-amd64_Packages")), "Package: curl
Version: 7.88.1-10
Architecture: amd64
");
        write(&r.join(format!("{l}/h_debian_dists_bookworm-backports_main_binary-amd64_Packages")), "Package: curl\nVersion: 8.9.0-1~bpo12+1\nArchitecture: amd64\n");
        write(&r.join(format!("{l}/h_debian_dists_bookworm-backports_InRelease")), "Suite: bookworm-backports\nNotAutomatic: yes\nSHA256:\n x\n");
        let u = collect_at(r.to_str().unwrap(), Duration::from_secs(10));
        assert_eq!(u.status, "ok");
        assert_eq!(u.total, 0);
    }

    #[test]
    fn apt_without_index_is_unavailable_not_error() {
        let d = tempfile::tempdir().unwrap();
        write(&d.path().join("var/lib/dpkg/status"), "Package: a\nStatus: install ok installed\nArchitecture: all\nVersion: 1\n");
        let u = collect_at(d.path().to_str().unwrap(), Duration::from_secs(5));
        assert_eq!((u.status.as_str(), u.reason.as_str(), u.manager.as_str()), ("unavailable", "no_index", "apt"));
        write(&d.path().join("var/lib/apt/lists/h_debian_dists_x_main_binary-amd64_Packages.xz"), "x");
        let u = collect_at(d.path().to_str().unwrap(), Duration::from_secs(5));
        assert_eq!(u.reason, "compressed_index");
    }

    #[test]
    fn apt_gz_index_and_timeout() {
        use std::io::Write;
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(&r.join("var/lib/dpkg/status"), "Package: a\nStatus: install ok installed\nArchitecture: all\nVersion: 1\n");
        let p = r.join("var/lib/apt/lists/h_debian_dists_x_main_binary-amd64_Packages.gz");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        let mut e = flate2::write::GzEncoder::new(std::fs::File::create(&p).unwrap(), flate2::Compression::fast());
        e.write_all(b"Package: a\nVersion: 2\nArchitecture: all\n").unwrap();
        e.finish().unwrap();
        let u = collect_at(r.to_str().unwrap(), Duration::from_secs(5));
        assert_eq!(u.total, 1, "{u:?}");
        // damaged file: partial/unavailable, no panic
        std::fs::write(&p, b"not gzip").unwrap();
        let u = collect_at(r.to_str().unwrap(), Duration::from_secs(5));
        assert_eq!(u.status, "unavailable");
    }

    #[test]
    fn manager_detection() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().to_str().unwrap();
        assert_eq!(manager(r), "none");
        let u = collect_at(r, Duration::from_secs(1));
        assert_eq!((u.status.as_str(), u.reason.as_str()), ("unavailable", "no_manager"));
        std::fs::create_dir_all(d.path().join("lib/apk/db")).unwrap();
        std::fs::write(d.path().join("lib/apk/db/installed"), "").unwrap();
        assert_eq!(manager(r), "apk");
        let u = collect_at(r, Duration::from_secs(1));
        assert_eq!(u.reason, "not_supported");
    }

    const UPDATEINFO: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<updates>
<update from="releng@almalinux.org" status="final" type="security" version="2">
  <id>ALSA-2024:1234</id>
  <title>Important: openssl security update</title>
  <severity>Important</severity>
  <references>
    <reference href="https://access.redhat.com/errata/RHSA-2024:1234" id="RHSA-2024:1234" type="self" title="RHSA-2024:1234"/>
    <reference href="https://access.redhat.com/security/cve/CVE-2024-0001" id="CVE-2024-0001" type="cve" title="CVE-2024-0001"/>
    <reference href="x" id="CVE-2024-0002" type="cve" title="CVE-2024-0002"/>
  </references>
  <pkglist><collection short="x"><name>BaseOS</name>
    <package name="openssl" epoch="1" version="3.0.7" release="28.el9_4" arch="x86_64" src="x.src.rpm"><filename>a.rpm</filename></package>
    <package name="openssl-libs" epoch="1" version="3.0.7" release="28.el9_4" arch="x86_64" src="x.src.rpm"><filename>b.rpm</filename></package>
  </collection></pkglist>
</update>
<update from="x" status="final" type="bugfix" version="1">
  <id>ALBA-2024:2</id><severity>None</severity>
  <pkglist><collection short="y">
    <package name="tzdata" epoch="0" version="2024a" release="2.el9" arch="noarch"><filename>c.rpm</filename></package>
    <package name="kernel-core" epoch="0" version="5.14.0" release="427.13.1.el9_4" arch="x86_64"><filename>k.rpm</filename></package>
  </collection></pkglist>
</update>
</updates>"#;

    #[test]
    fn updateinfo_and_rpm_pending() {
        let advs = parse_updateinfo(UPDATEINFO);
        assert_eq!(advs.len(), 2);
        assert_eq!(advs[0].cves, vec!["CVE-2024-0001", "CVE-2024-0002"]);
        assert_eq!(advs[0].pkgs[0].evr, "3.0.7-28.el9_4");
        let inst = parse_rpm_installed(
            "openssl\t1\t3.0.7-27.el9\tx86_64\topenssl-3.0.7-27.el9.src.rpm\nopenssl-libs\t1\t3.0.7-27.el9\tx86_64\topenssl-3.0.7-27.el9.src.rpm\ntzdata\t0\t2024a-2.el9\tnoarch\nkernel-core\t0\t5.14.0-362.8.1.el9_3\tx86_64\nkernel-core\t0\t5.14.0-284.el9\tx86_64\n",
        );
        let mut p = pending_from_advisories(&advs, &inst);
        p.sort_by(|a, b| a.name.cmp(&b.name));
        let names: Vec<&str> = p.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, vec!["kernel-core", "openssl", "openssl-libs"], "tzdata is already current");
        let o = p.iter().find(|x| x.name == "openssl").unwrap();
        assert!(o.security && o.severity == "Important" && o.installed == "1:3.0.7-27.el9" && o.candidate == "1:3.0.7-28.el9_4");
        assert_eq!(o.cves.len(), 2);
        let l = p.iter().find(|x| x.name == "openssl-libs").unwrap();
        assert_eq!(l.src, "openssl");
        let k = p.iter().find(|x| x.name == "kernel-core").unwrap();
        assert!(k.kernel && !k.security && k.installed == "5.14.0-362.8.1.el9_3");
    }

    #[test]
    fn rpm_end_to_end_with_gz_and_missing_cache() {
        use std::io::Write;
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        std::fs::create_dir_all(r.join("var/lib/rpm")).unwrap();
        std::fs::create_dir_all(r.join("etc/dnf")).unwrap();
        assert_eq!(manager(r.to_str().unwrap()), "dnf");
        let u = collect_at(r.to_str().unwrap(), Duration::from_secs(5));
        assert_eq!((u.status.as_str(), u.reason.as_str()), ("unavailable", "no_metadata"));
        let rd = r.join("var/cache/dnf/baseos-abc/repodata");
        std::fs::create_dir_all(&rd).unwrap();
        let mut e = flate2::write::GzEncoder::new(std::fs::File::create(rd.join("h-updateinfo.xml.gz")).unwrap(), flate2::Compression::fast());
        e.write_all(UPDATEINFO.as_bytes()).unwrap();
        e.finish().unwrap();
        std::fs::write(r.join("rpm-qa.txt"), "openssl\t1\t3.0.7-27.el9\tx86_64\n").unwrap();
        let u = collect_at(r.to_str().unwrap(), Duration::from_secs(5));
        assert_eq!(u.status, "ok", "{u:?}");
        assert_eq!((u.total, u.security), (1, 1));
        assert_eq!(u.coverage, "advisories");
        // zstd metadata only: reported, not guessed
        std::fs::remove_file(rd.join("h-updateinfo.xml.gz")).unwrap();
        std::fs::write(rd.join("h-updateinfo.xml.zst"), b"x").unwrap();
        let u = collect_at(r.to_str().unwrap(), Duration::from_secs(5));
        assert_eq!((u.status.as_str(), u.reason.as_str()), ("unavailable", "compressed_index"));
    }

    #[test]
    fn livepatch_detection() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().to_str().unwrap();
        assert!(!livepatch(r).active);
        write(&d.path().join("sys/kernel/livepatch/kpatch_1/enabled"), "1\n");
        write(&d.path().join("sys/kernel/livepatch/kpatch_2/enabled"), "0\n");
        let l = livepatch(r);
        assert!(l.active && l.patches == vec!["kpatch_1"]);
    }

    #[test]
    fn truncation_keeps_exact_totals() {
        let mut u = Updates::default();
        for i in 0..300 {
            u.pending.push(Pending { name: format!("p{i:03}"), security: i % 10 == 0, ..Default::default() });
        }
        finish(&mut u);
        assert_eq!((u.total, u.security, u.pending.len(), u.truncated), (300, 30, MAX_PENDING, true));
        assert!(u.pending[0].security);
    }
}

#[cfg(test)]
mod lz4_index_tests {
    use super::*;

    fn lists_with_lz4(r: &std::path::Path, status: &str) {
        let d = r.join("var/lib/apt/lists");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::create_dir_all(r.join("var/lib/dpkg")).unwrap();
        std::fs::write(r.join("var/lib/dpkg/status"), status).unwrap();
        std::fs::write(
            d.join("security.ubuntu.com_ubuntu_dists_noble-security_main_binary-amd64_Packages.lz4"),
            include_bytes!("../testdata/ubuntu-security-main-excerpt.lz4"),
        )
        .unwrap();
    }

    /// A2 of the lab test: apt on Ubuntu keeps its indexes as `*_Packages.lz4`; the inventory used to give up
    /// (`unavailable / compressed_index`). Real index (excerpt written by the lz4 program), installed versions older than the index.
    #[test]
    fn apt_lz4_index_is_read() {
        let d = tempfile::tempdir().unwrap();
        lists_with_lz4(
            d.path(),
            "Package: aide\nStatus: install ok installed\nArchitecture: amd64\nVersion: 0.18.6-2build1\n\n\
             Package: accountsservice\nStatus: install ok installed\nArchitecture: amd64\nVersion: 23.13.9-2ubuntu6.1\n\n\
             Package: adsys\nStatus: install ok installed\nArchitecture: amd64\nVersion: 0.16.3~24.04.2ubuntu0.24.04.1\n",
        );
        let u = collect_at(d.path().to_str().unwrap(), Duration::from_secs(10));
        assert_eq!((u.status.as_str(), u.reason.as_str()), ("ok", ""), "{u:?}");
        // aide is older than the index (security suite), the other two are current
        let names: Vec<&str> = u.pending.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["aide"], "{u:?}");
        let p = &u.pending[0];
        assert!(p.security && p.candidate == "0.18.6-2ubuntu0.1" && p.origin == "noble-security", "{p:?}");
        assert!(u.read_bytes > 6000);
    }

    /// a damaged `.lz4` is `partial`/`unavailable` with a reason, never a panic; other compressions stay `compressed_index`
    #[test]
    fn apt_damaged_lz4_index_is_reported() {
        let d = tempfile::tempdir().unwrap();
        lists_with_lz4(d.path(), "Package: aide\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n");
        let p = d.path().join("var/lib/apt/lists/security.ubuntu.com_ubuntu_dists_noble-security_main_binary-amd64_Packages.lz4");
        let mut b = std::fs::read(&p).unwrap();
        b.truncate(b.len() / 2);
        std::fs::write(&p, b).unwrap();
        let u = collect_at(d.path().to_str().unwrap(), Duration::from_secs(10));
        assert_eq!((u.status.as_str(), u.reason.as_str()), ("unavailable", "unreadable"), "{u:?}");
    }
}

/// B1 of the verification: the candidate follows apt pin priorities (backports 100 / NotAutomatic 1 never beat the
/// installed or a 500 version). Fixtures are excerpts of real `apt-get update` states of the Docker images
/// debian:12 (+ bookworm-backports), debian:13 (+ trixie-backports), ubuntu:22.04 and ubuntu:24.04 (with -backports); the
/// expectation is the output of `apt list --upgradable` in the same container.
#[cfg(test)]
mod pin_priority_tests {
    use super::*;

    fn fixture(name: &str) -> String {
        format!("{}/testdata/apt-pins/{name}", env!("CARGO_MANIFEST_DIR"))
    }

    /// name -> candidate version from `apt list --upgradable`
    fn apt_expected(name: &str) -> BTreeMap<String, String> {
        let t = std::fs::read_to_string(format!("{}/apt-list-upgradable.txt", fixture(name))).unwrap();
        t.lines()
            .filter_map(|l| {
                let (n, rest) = l.split_once('/')?;
                let mut it = rest.split_whitespace();
                it.next()?;
                Some((n.to_string(), it.next()?.to_string()))
            })
            .collect()
    }

    fn check(name: &str) {
        let r = fixture(name);
        // the fixture really contains a backports index (otherwise it proves nothing)
        let bpo = std::fs::read_dir(format!("{r}/var/lib/apt/lists")).unwrap().flatten().any(|e| e.file_name().to_string_lossy().contains("backports_main"));
        assert!(bpo, "{name}: no backports index in the fixture");
        let u = collect_at(&r, Duration::from_secs(10));
        assert_eq!((u.status.as_str(), u.reason.as_str()), ("ok", ""), "{name}: {u:?}");
        assert!(!u.pins_ignored);
        let got: BTreeMap<String, String> = u.pending.iter().map(|p| (p.name.clone(), p.candidate.clone())).collect();
        assert_eq!(got, apt_expected(name), "{name}");
        assert_eq!(u.total as usize, got.len());
    }

    #[test]
    fn debian12_with_backports_equals_apt() {
        check("debian12");
    }
    #[test]
    fn debian13_with_backports_equals_apt() {
        check("debian13");
    }
    #[test]
    fn ubuntu2204_with_backports_equals_apt() {
        check("ubuntu2204");
    }
    #[test]
    fn ubuntu2404_with_backports_equals_apt() {
        check("ubuntu2404");
    }

    fn root_with(status: &str, pkgs: &[(&str, &str, &str)], prefs: &[(&str, &str)], conf: &str) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        let l = r.join("var/lib/apt/lists");
        std::fs::create_dir_all(&l).unwrap();
        std::fs::create_dir_all(r.join("var/lib/dpkg")).unwrap();
        std::fs::write(r.join("var/lib/dpkg/status"), status).unwrap();
        for (suite, hdr, body) in pkgs {
            std::fs::write(l.join(format!("h_debian_dists_{suite}_main_binary-amd64_Packages")), body).unwrap();
            std::fs::write(l.join(format!("h_debian_dists_{suite}_InRelease")), hdr).unwrap();
        }
        if !prefs.is_empty() {
            std::fs::create_dir_all(r.join("etc/apt/preferences.d")).unwrap();
            for (n, c) in prefs {
                std::fs::write(r.join("etc/apt/preferences.d").join(n), c).unwrap();
            }
        }
        if !conf.is_empty() {
            std::fs::create_dir_all(r.join("etc/apt/apt.conf.d")).unwrap();
            std::fs::write(r.join("etc/apt/apt.conf.d/99x"), conf).unwrap();
        }
        d
    }

    const ST: &str = "Package: curl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 7.88.1-10\n";
    const MAIN: &str = "Package: curl\nVersion: 7.88.1-10\nArchitecture: amd64\n";
    const BPO: &str = "Package: curl\nVersion: 8.9.0-1~bpo12+1\nArchitecture: amd64\n";
    const H_MAIN: &str = "Suite: oldstable\nCodename: bookworm\n";
    const H_BPO: &str = "Suite: oldstable-backports\nCodename: bookworm-backports\nNotAutomatic: yes\nButAutomaticUpgrades: yes\n";
    const H_NA: &str = "Suite: experimental\nCodename: experimental\nNotAutomatic: yes\n";

    fn run(d: &tempfile::TempDir) -> Updates {
        collect_at(d.path().to_str().unwrap(), Duration::from_secs(5))
    }

    #[test]
    fn backport_does_not_beat_500_but_wins_when_installed_only_from_status() {
        // curl is also in bookworm (500): the backport (100) loses
        let d = root_with(ST, &[("bookworm", H_MAIN, MAIN), ("bookworm-backports", H_BPO, BPO)], &[], "");
        assert_eq!(run(&d).total, 0);
        // installed version in no source (priority 100 of the status file): a newer backport (100) wins on the version tie
        let d = root_with(ST, &[("bookworm-backports", H_BPO, BPO)], &[], "");
        assert_eq!(run(&d).pending[0].candidate, "8.9.0-1~bpo12+1");
        // installed from the backports itself stays there: the newer backport version is offered
        let st = "Package: curl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 8.8.0-1~bpo12+1\n";
        let both = format!("{BPO}\nPackage: curl\nVersion: 8.8.0-1~bpo12+1\nArchitecture: amd64\n");
        let d = root_with(st, &[("bookworm", H_MAIN, MAIN), ("bookworm-backports", H_BPO, &both)], &[], "");
        assert_eq!(run(&d).pending[0].candidate, "8.9.0-1~bpo12+1");
    }

    #[test]
    fn not_automatic_without_upgrades_flag_never_wins() {
        let d = root_with(ST, &[("experimental", H_NA, "Package: curl\nVersion: 9\nArchitecture: amd64\n")], &[], "");
        assert_eq!(run(&d).total, 0);
    }

    #[test]
    fn simple_pins_are_applied() {
        let pin = "Package: curl\nPin: release n=bookworm-backports\nPin-Priority: 900\n";
        let d = root_with(ST, &[("bookworm", H_MAIN, MAIN), ("bookworm-backports", H_BPO, BPO)], &[("backports", pin)], "");
        let u = run(&d);
        assert!(!u.pins_ignored);
        assert_eq!(u.pending[0].candidate, "8.9.0-1~bpo12+1");
        // a negative priority removes the update (the source is read although it is NotAutomatic, pins exist)
        let pin = "Package: *\nPin: release a=oldstable-backports\nPin-Priority: -1\n";
        let d = root_with(ST, &[("bookworm-backports", H_BPO, BPO)], &[("x.pref", pin)], "");
        assert_eq!(run(&d).total, 0);
        // version pin
        let pin = "Package: curl\nPin: version 7.88.*\nPin-Priority: 1000\n";
        let d = root_with(ST, &[("bookworm-backports", H_BPO, BPO)], &[("v", pin)], "");
        assert_eq!(run(&d).total, 0);
        // Default-Release raises bookworm-backports to 990
        let d = root_with(ST, &[("bookworm", H_MAIN, MAIN), ("bookworm-backports", H_BPO, BPO)], &[], "APT::Default-Release \"bookworm-backports\";\n");
        assert_eq!(run(&d).total, 1);
        // a file with another extension is not read by apt
        let pin = "Package: curl\nPin: release n=bookworm-backports\nPin-Priority: 900\n";
        let d = root_with(ST, &[("bookworm", H_MAIN, MAIN), ("bookworm-backports", H_BPO, BPO)], &[("backports.disabled", pin)], "");
        assert_eq!(run(&d).total, 0);
    }

    #[test]
    fn unknown_pins_set_pins_ignored_and_keep_default_priorities() {
        for pin in [
            "Package: /cur.*/\nPin: release n=bookworm-backports\nPin-Priority: 900\n",
            "Package: curl\nPin: origin deb.debian.org\nPin-Priority: 900\n",
            "Package: curl\nPin: release c=main\nPin-Priority: 900\n",
            "Package: curl\nPin: release n=bookworm\nPin-Priority: 1001\n",
            "Package: curl\nPin-Priority: 900\n",
        ] {
            let d = root_with(ST, &[("bookworm", H_MAIN, MAIN), ("bookworm-backports", H_BPO, BPO)], &[("p", pin)], "");
            let u = run(&d);
            assert!(u.pins_ignored, "{pin}");
            assert_eq!(u.status, "ok");
            assert_eq!(u.total, 0, "{pin}");
        }
    }
}

/// Lab measurement (not part of the normal run): `TYROSD_TEST_ROOT=/path cargo test -p tyrosd-inventory real_root -- --ignored --nocapture`
#[cfg(test)]
mod real_root_measure {
    #[test]
    #[ignore]
    fn real_root() {
        let Ok(root) = std::env::var("TYROSD_TEST_ROOT") else { return };
        let t = std::time::Instant::now();
        let u = super::collect_at(&root, std::time::Duration::from_secs(120));
        eprintln!("status={} reason={} method={} total={} security={} read_bytes={} took={:?}", u.status, u.reason, u.method, u.total, u.security, u.read_bytes, t.elapsed());
        let st = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        eprintln!("{}", st.lines().filter(|l| l.starts_with("VmHWM") || l.starts_with("VmRSS")).collect::<Vec<_>>().join("  "));
        for p in u.pending.iter().take(30) {
            eprintln!("  {} {} -> {} sec={}", p.name, p.installed, p.candidate, p.security);
        }
    }
}
