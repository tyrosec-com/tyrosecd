//! 0.9.21 (A4): packet counters for the attack map (`MetricPoint.net`, `NetCounters`).
//!
//! Sources (all read only, nothing is changed here):
//! - own drops: the `counter` of the drop rules of the agent's own nftables table `inet tyrosec` (chains `input` = IP blocks,
//!   `web_input`/`web_pre` = HTTP blocks). Read with `nft -j list chain …` (only these chains, at most once a minute).
//! - kernel: `/proc/net/snmp` (`Tcp OutRsts`, `Tcp AttemptFails`, `Udp NoPorts`).
//! - foreign drops: counters of the policy DROP and of the DROP/REJECT rules of other firewalls (ufw, fail2ban, Docker, firewalld, …),
//!   from `iptables-save -c` and `nft list ruleset` (every 10 minutes, output limited, whole numbers per category, no addresses).
//!
//! Rules of the road: every value is cumulative; a source that is not available is reported with its state and zero values, never
//! as a measured zero; a failing or slow helper keeps the last value (never blocks, `core::cmd` limits time and size);
//! the whole module is off with `TYROSD_NET_COUNTERS=0` or `net_counters = false` in agent.toml (then nothing is read and no
//! `counter` is added to the own rules).

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use tyrosd_proto::NetCounters;

static OFF: AtomicBool = AtomicBool::new(false);

/// Agent configuration `net_counters`
pub fn set_enabled(on: bool) {
    OFF.store(!on, Ordering::Relaxed);
}

/// Not-Aus: `TYROSD_NET_COUNTERS=0` or `net_counters = false`
pub fn enabled() -> bool {
    static ENV: OnceLock<bool> = OnceLock::new();
    *ENV.get_or_init(|| std::env::var("TYROSD_NET_COUNTERS").map(|v| v.trim() != "0").unwrap_or(true)) && !OFF.load(Ordering::Relaxed)
}

fn fnv(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn have(name: &str) -> bool {
    ["/usr/sbin", "/sbin", "/usr/bin", "/bin", "/usr/local/sbin", "/usr/local/bin"].iter().any(|d| std::path::Path::new(d).join(name).is_file())
}

/// Is the kernel module loaded? Reading the firewall must never load modules (`iptables-save` and `nft` do that on demand), so the readers
/// only start when the kernel has the part already: `/sys/module/<m>` or `/proc/modules` shows it, or (kernel with the firewall built in:
/// no module entry at all) the symbol `sym` is in `/proc/kallsyms`. The slow last way is asked at most every 10 minutes.
///
/// 0.9.21 (B11): under the service sandbox (`ProtectKernelTunables=yes`) `/proc/kallsyms` cannot be opened and a built-in firewall has no
/// module entry, so "not readable" must not mean "not loaded". Then the kernel build configuration decides (`/boot/config-<release>`:
/// `=y` built in = loaded, `=m` and no module entry = not loaded). Without a readable configuration the state is unknown, and then the
/// reader just tries (the caller classifies the error of the real `nft` call): fail-open, the unit stays hardened.
fn module_loaded(name: &str, sym: &str) -> bool {
    if std::path::Path::new("/sys/module").join(name).exists() {
        return true;
    }
    if std::fs::read_to_string("/proc/modules").map(|t| t.lines().any(|l| l.split_whitespace().next() == Some(name))).unwrap_or(false) {
        return true;
    }
    static CACHE: Mutex<Vec<(String, Instant, bool)>> = Mutex::new(Vec::new());
    let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, t, v)) = g.iter().find(|(n, _, _)| n == name) {
        if t.elapsed() < Duration::from_secs(600) {
            return *v;
        }
    }
    let v = match kallsyms_has(sym) {
        Some(v) => v,
        None => kconfig_state(&format!("CONFIG_{}", name.to_ascii_uppercase())).unwrap_or(true),
    };
    g.retain(|(n, _, _)| n != name);
    g.push((name.to_string(), Instant::now(), v));
    v
}

/// Is the (exported) symbol part of the running kernel (built in) or of a loaded module? Reads the list line by line.
/// `None` = the list cannot be read (sandbox, `kptr_restrict`, no `CONFIG_KALLSYMS`): unknown, not "no".
fn kallsyms_has(sym: &str) -> Option<bool> {
    use std::io::BufRead;
    let f = std::fs::File::open("/proc/kallsyms").ok()?;
    let mut n = 0usize;
    let found = std::io::BufReader::new(f).lines().map_while(Result::ok).inspect(|_| n += 1).any(|l| l.split_whitespace().nth(2) == Some(sym));
    // an empty list is an unreadable one
    if found || n > 0 { Some(found) } else { None }
}

/// Kernel configuration value of `key` from `/boot/config-<release>`: `Some(true)` for `y`, `Some(false)` for `m` or `n` (a module is
/// only "loaded" when `/proc/modules` says so, checked before), `None` when the file is missing.
fn kconfig_state(key: &str) -> Option<bool> {
    let rel = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
    let text = std::fs::read_to_string(format!("/boot/config-{}", rel.trim())).ok()?;
    kconfig_value(&text, key)
}

fn kconfig_value(text: &str, key: &str) -> Option<bool> {
    for l in text.lines() {
        if let Some(v) = l.strip_prefix(key).and_then(|r| r.strip_prefix('=')) {
            return Some(v.trim() == "y");
        }
        if l.trim() == format!("# {key} is not set") {
            return Some(false);
        }
    }
    None
}

/// nftables core loaded (own chains, `nft list ruleset`, iptables-nft)
fn nft_loaded() -> bool {
    module_loaded("nf_tables", "nft_register_chain_type")
}

/// `iptables-save` is the nft variant (symlink to `xtables-nft-multi` or similar); otherwise it is the legacy one, which loads `ip_tables`
fn ipt_is_nft(path: &str) -> bool {
    let mut p = std::path::PathBuf::from(path);
    // alternatives: /usr/sbin/iptables-save -> /etc/alternatives/iptables-save -> /usr/sbin/iptables-nft-save
    for _ in 0..4 {
        match std::fs::read_link(&p) {
            Ok(t) => p = if t.is_absolute() { t } else { p.parent().map(|d| d.join(&t)).unwrap_or(t) },
            Err(_) => break,
        }
    }
    p.file_name().map(|n| n.to_string_lossy().contains("nft")).unwrap_or(false)
}

/// legacy iptables loaded: `/proc/net/ip_tables_names` exists only then
fn ipt_legacy_loaded() -> bool {
    std::path::Path::new("/proc/net/ip_tables_names").exists()
}

fn has_net_admin() -> bool {
    // CapEff bit 12 = CAP_NET_ADMIN
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find_map(|l| l.strip_prefix("CapEff:").map(|v| v.trim().to_string())))
        .and_then(|h| u64::from_str_radix(&h, 16).ok())
        .map(|c| c & (1 << 12) != 0)
        .unwrap_or(true)
}

// ---------------------------------------------------------------------------------------------------------------------------------
// parsers (pure, tested with fixtures)

/// `/proc/net/snmp`: (Tcp OutRsts, Tcp AttemptFails, Udp NoPorts)
pub fn parse_snmp(text: &str) -> Option<(u64, u64, u64)> {
    let mut tcp = None;
    let mut udp = None;
    let mut lines = text.lines().peekable();
    while let Some(h) = lines.next() {
        let Some(v) = lines.peek() else { break };
        let proto = h.split(':').next().unwrap_or("");
        if v.split(':').next() != Some(proto) {
            continue;
        }
        let names: Vec<&str> = h.split_whitespace().skip(1).collect();
        let vals: Vec<u64> = v.split_whitespace().skip(1).map(|x| x.parse().unwrap_or(0)).collect();
        let get = |n: &str| names.iter().position(|x| *x == n).and_then(|i| vals.get(i).copied());
        match proto {
            "Tcp" => tcp = Some((get("OutRsts")?, get("AttemptFails")?)),
            "Udp" => udp = get("NoPorts"),
            _ => {}
        }
    }
    let (r, f) = tcp?;
    Some((r, f, udp?))
}

/// Own chain from `nft -j list chain`: (sum of the packets of the DROP rules that have a counter, number of such rules, rule handles)
pub fn parse_own_chain(json: &str) -> Option<(u64, usize, Vec<u64>)> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let items = v.get("nftables")?.as_array()?;
    let (mut pk, mut n, mut handles) = (0u64, 0usize, Vec::new());
    for it in items {
        let Some(r) = it.get("rule") else { continue };
        let Some(ex) = r.get("expr").and_then(|e| e.as_array()) else { continue };
        let drop = ex.iter().any(|e| e.get("drop").is_some());
        let counter = ex.iter().find_map(|e| e.get("counter"));
        if drop {
            if let Some(c) = counter {
                pk = pk.saturating_add(c.get("packets").and_then(|p| p.as_u64()).unwrap_or(0));
                n += 1;
                if let Some(h) = r.get("handle").and_then(|h| h.as_u64()) {
                    handles.push(h);
                }
            }
        }
    }
    Some((pk, n, handles))
}

/// Foreign drops by category
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Foreign {
    /// total of all categories (packets)
    pub total: u64,
    pub by_cat: BTreeMap<String, u64>,
    /// `iptables-save` | `nft` | `iptables-save+nft`
    pub src: String,
}

impl Foreign {
    fn add(&mut self, cat: &str, n: u64) {
        if n == 0 {
            return;
        }
        self.total = self.total.saturating_add(n);
        if self.by_cat.len() < 16 || self.by_cat.contains_key(cat) {
            let e = self.by_cat.entry(cat.to_string()).or_insert(0);
            *e = e.saturating_add(n);
        } else {
            *self.by_cat.entry("other".into()).or_insert(0) += n;
        }
    }
}

fn cat_of_chain(chain: &str) -> &'static str {
    let l = chain.to_ascii_lowercase();
    if l.starts_with("ufw") {
        "ufw"
    } else if l.starts_with("f2b") || l.contains("fail2ban") {
        "fail2ban"
    } else if l.starts_with("docker") {
        "docker"
    } else if l.starts_with("in_") || l.starts_with("fwd_") || l.starts_with("filter_in") || l.starts_with("filter_fwd") || l.contains("firewalld") {
        "firewalld"
    } else {
        "other"
    }
}

/// `iptables-save -c`: counters of the policies DROP of INPUT/FORWARD (category `policy`) and of the rules `-j DROP|REJECT`
/// (category by chain). Rules with the comment `tyrosec` (the agent's own iptables fallback) are not foreign.
pub fn parse_iptables_save(text: &str) -> Foreign {
    let mut f = Foreign { src: "iptables-save".into(), ..Default::default() };
    let num = |s: &str| s.parse::<u64>().unwrap_or(0);
    for l in text.lines() {
        let l = l.trim();
        // policy line: `:INPUT DROP [400:24000]`
        if let Some(r) = l.strip_prefix(':') {
            let mut it = r.split_whitespace();
            let (Some(chain), Some(pol), Some(cnt)) = (it.next(), it.next(), it.next()) else { continue };
            if pol == "DROP" && (chain == "INPUT" || chain == "FORWARD") {
                let p = cnt.trim_matches(['[', ']']).split(':').next().map(num).unwrap_or(0);
                f.add("policy", p);
            }
            continue;
        }
        // rule line: `[12:720] -A CHAIN … -j DROP`
        let Some(rest) = l.strip_prefix('[') else { continue };
        let Some((cnt, rule)) = rest.split_once("] ") else { continue };
        let Some(chain) = rule.strip_prefix("-A ").and_then(|r| r.split_whitespace().next()) else { continue };
        let verdict_drop = rule.split_whitespace().collect::<Vec<_>>().windows(2).any(|w| (w[0] == "-j" || w[0] == "-g") && (w[1] == "DROP" || w[1] == "REJECT"));
        if !verdict_drop || rule.contains("--comment tyrosec") || rule.contains("--comment \"tyrosec\"") {
            continue;
        }
        if chain == "OUTPUT" {
            continue;
        }
        let p = cnt.split(':').next().map(num).unwrap_or(0);
        f.add(cat_of_chain(chain), p);
    }
    f
}

/// `nft list ruleset`: rules with `counter packets N bytes M … drop|reject`. Skipped: the agent's tables (`tyrosec`, `tyrosec_iso`) and,
/// when `iptables-save` was read as well, the tables the iptables-nft wrapper creates (family ip/ip6: filter, nat, mangle, raw, security),
/// which `iptables-save` has counted already.
pub fn parse_nft_ruleset(text: &str, skip_iptables_tables: bool) -> Foreign {
    let mut f = Foreign { src: "nft".into(), ..Default::default() };
    let (mut table, mut family, mut chain) = (String::new(), String::new(), String::new());
    for l in text.lines() {
        let t = l.trim();
        if let Some(r) = t.strip_prefix("table ") {
            let mut it = r.split_whitespace();
            family = it.next().unwrap_or("").to_string();
            table = it.next().unwrap_or("").to_string();
            chain.clear();
            continue;
        }
        if let Some(r) = t.strip_prefix("chain ") {
            chain = r.split_whitespace().next().unwrap_or("").to_string();
            continue;
        }
        if table.starts_with("tyrosec") {
            continue;
        }
        if skip_iptables_tables && (family == "ip" || family == "ip6") && matches!(table.as_str(), "filter" | "nat" | "mangle" | "raw" | "security") {
            continue;
        }
        let w: Vec<&str> = t.split_whitespace().collect();
        let Some(ci) = w.iter().position(|x| *x == "counter") else { continue };
        if w.get(ci + 1) != Some(&"packets") {
            continue;
        }
        let Some(pk) = w.get(ci + 2).and_then(|x| x.parse::<u64>().ok()) else { continue };
        // verdict after the counter (also `reject with …`)
        let drop = w.iter().skip(ci + 4).any(|x| *x == "drop" || *x == "reject");
        if !drop {
            continue;
        }
        let cat = match cat_of_chain(&chain) {
            "other" => cat_of_chain(&table),
            c => c,
        };
        f.add(cat, pk);
    }
    f
}

// ---------------------------------------------------------------------------------------------------------------------------------
// reader

/// Last foreign reading, also for the inventory (`firewall.counters`)
static FOREIGN: Mutex<Option<(Foreign, String)>> = Mutex::new(None);

/// What the inventory reports: (total, by category, source, state)
pub fn foreign_snapshot() -> Option<(Foreign, String)> {
    FOREIGN.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map(|s| s.trim().replace('-', "")).unwrap_or_default()
}

fn nft_chain(chain: &str) -> Option<tyrosd_core::cmd::Output> {
    // never load `nf_tables` just to look: without the module there is no table of ours
    if !nft_loaded() {
        return None;
    }
    let nft = if std::path::Path::new("/usr/sbin/nft").exists() { "/usr/sbin/nft" } else { "nft" };
    tyrosd_core::cmd::output(Command::new(nft).args(["-j", "list", "chain", "inet", "tyrosec", chain]), Duration::from_secs(3), 1 << 20)
}

pub struct Reader {
    boot: String,
    own: Option<(u64, u64, u64, &'static str)>,
    web_absent_until: Option<Instant>,
    last_foreign: Option<Instant>,
    /// rule handles of the last complete reading (the epoch must not jump when one `nft` call times out)
    last_handles: Vec<u64>,
    /// `nft -j` works (probed once)
    json_ok: Option<bool>,
}

impl Default for Reader {
    fn default() -> Self {
        Reader { boot: boot_id(), own: None, web_absent_until: None, last_foreign: None, last_handles: Vec::new(), json_ok: None }
    }
}

impl Reader {
    /// Read the counters (called once per metric window, about once a minute). `None` = module off.
    pub fn sample(&mut self) -> Option<NetCounters> {
        if !enabled() {
            return None;
        }
        let mut n = NetCounters::default();
        // --- kernel counters
        match std::fs::read_to_string("/proc/net/snmp").ok().and_then(|t| parse_snmp(&t)) {
            Some((r, a, u)) => {
                n.tcp_out_rsts = r;
                n.tcp_attempt_fails = a;
                n.udp_no_ports = u;
                n.snmp_state = "ok".into();
            }
            None => n.snmp_state = "unsupported".into(),
        }
        // --- own drop rules
        let (own, web, state, handles) = self.read_own();
        n.own_state = state.into();
        if state == "ok" {
            n.own_drop_pkts = own;
            n.own_web_drop_pkts = web;
        }
        // --- foreign
        if self.last_foreign.is_none_or(|t| t.elapsed() >= Duration::from_secs(600)) {
            self.last_foreign = Some(Instant::now());
            spawn_foreign();
        }
        match FOREIGN.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            Some((f, st)) if st == "ok" => {
                n.policy_drop_pkts = f.total;
                n.policy_state = "ok".into();
            }
            Some((_, st)) => n.policy_state = st.clone(),
            None => n.policy_state = "unsupported".into(),
        }
        // epoch: changes with the boot and when the own rules are rebuilt (new handles); never 0
        let mut h = handles;
        h.sort_unstable();
        n.epoch = fnv(&format!("{}:{:?}", self.boot, h)) | 1;
        Some(n)
    }

    /// (own packets, of which web, state, rule handles)
    fn read_own(&mut self) -> (u64, u64, &'static str, Vec<u64>) {
        if !have("nft") {
            return (0, 0, "unsupported", vec![]);
        }
        if !nft_loaded() {
            // no nftables in the kernel (yet): no table of ours, and nothing is loaded for a look
            return (0, 0, "no_rules", vec![]);
        }
        let Some(o) = nft_chain("input") else {
            // timeout or not startable: keep the last value
            return match self.own {
                Some((a, w, _, _)) => (a, w, "ok", self.last_handles.clone()),
                None => (0, 0, "unsupported", vec![]),
            };
        };
        if !o.status.success() {
            // the chain does not exist (no block made yet), or the agent may not read the firewall, or this nft has no JSON (`-j`):
            // only the first case is "no rules". One probe `nft -j list tables` tells (cached: it must not run every minute)
            let json_ok = *self.json_ok.get_or_insert_with(|| {
                let nft = if std::path::Path::new("/usr/sbin/nft").exists() { "/usr/sbin/nft" } else { "nft" };
                tyrosd_core::cmd::output(Command::new(nft).args(["-j", "list", "tables"]), Duration::from_secs(3), 1 << 20).is_some_and(|o| o.status.success())
            });
            return (0, 0, if json_ok && has_net_admin() { "no_rules" } else { "unsupported" }, vec![]);
        }
        let Some((mut pk, rules, mut handles)) = parse_own_chain(&o.text()) else { return (0, 0, "unsupported", vec![]) };
        if rules == 0 {
            // rules exist without a counter (not migrated yet) or no drop rule at all
            return (0, 0, "no_rules", handles);
        }
        let mut web = 0u64;
        if self.web_absent_until.is_none_or(|t| Instant::now() >= t) {
            let mut found = false;
            for c in ["web_input", "web_pre"] {
                if let Some(w) = nft_chain(c).filter(|w| w.status.success()) {
                    if let Some((p, r, hs)) = parse_own_chain(&w.text()) {
                        if r > 0 {
                            web = web.saturating_add(p);
                            found = true;
                        }
                        handles.extend(hs);
                    }
                }
            }
            // no web chains: do not start two processes every minute for nothing
            self.web_absent_until = (!found).then(|| Instant::now() + Duration::from_secs(600));
        } else if let Some((_, w, _, _)) = self.own {
            web = w;
        }
        pk = pk.saturating_add(web);
        self.own = Some((pk, web, 0, "ok"));
        self.last_handles = handles.clone();
        (pk, web, "ok", handles)
    }
}

static FOREIGN_RUNNING: AtomicBool = AtomicBool::new(false);

/// The foreign reading runs in its own thread (never in the metric loop): a helper that hangs costs that thread, not the metrics.
/// One run at a time; the result goes to `FOREIGN`, `sample` only reads the last value.
fn spawn_foreign() {
    if FOREIGN_RUNNING.swap(true, Ordering::AcqRel) {
        return;
    }
    let r = std::thread::Builder::new().name("netcnt-foreign".into()).spawn(|| {
        let (f, st) = read_foreign();
        *FOREIGN.lock().unwrap_or_else(|e| e.into_inner()) = Some((f, st.to_string()));
        FOREIGN_RUNNING.store(false, Ordering::Release);
    });
    if r.is_err() {
        FOREIGN_RUNNING.store(false, Ordering::Release);
    }
}

/// Wait until a running foreign reading is done (lab and tests only; the service never waits)
#[doc(hidden)]
pub fn wait_foreign(max: Duration) {
    let t = Instant::now();
    while FOREIGN_RUNNING.load(Ordering::Acquire) && t.elapsed() < max {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// time limit per helper call and for the whole reading
const CALL_LIMIT: Duration = Duration::from_secs(5);
const TOTAL_BUDGET: Duration = Duration::from_secs(12);

/// Foreign firewalls: `iptables-save -c` (policy counters and iptables rules), `nft list ruleset` (native rules). State `ok` when
/// at least one source was read completely; `unsupported` when no tool exists or the output was cut; `no_permission` when a tool fails.
fn read_foreign() -> (Foreign, &'static str) {
    let ipt = ["/usr/sbin/iptables-save", "/sbin/iptables-save", "/usr/bin/iptables-save"].into_iter().find(|p| std::path::Path::new(p).exists());
    let nft = ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"].into_iter().find(|p| std::path::Path::new(p).exists());
    // only look at what is loaded already: the tools load kernel modules on demand, and a read-only look must not change the host
    let nft_on = nft_loaded();
    let ipt = ipt.filter(|p| if ipt_is_nft(p) { nft_on } else { ipt_legacy_loaded() });
    let nft = nft.filter(|_| nft_on);
    if ipt.is_none() && nft.is_none() {
        return (Foreign::default(), "unsupported");
    }
    let started = Instant::now();
    let mut total = Foreign::default();
    let (mut got, mut denied, mut cut) = (false, false, false);
    let mut ipt_ok = false;
    if let Some(p) = ipt {
        match tyrosd_core::cmd::output(Command::new(p).arg("-c"), CALL_LIMIT, 4 << 20) {
            Some(o) if o.status.success() && !o.truncated => {
                let f = parse_iptables_save(&o.text());
                for (c, n) in &f.by_cat {
                    total.add(c, *n);
                }
                got = true;
                ipt_ok = true;
                total.src = "iptables-save".into();
            }
            Some(o) if o.truncated => cut = true,
            Some(_) => denied = true,
            None => cut = true,
        }
    }
    if let Some(p) = nft.filter(|_| started.elapsed() < TOTAL_BUDGET - CALL_LIMIT) {
        // `-t` (terse): no set elements (fail2ban and block lists hold thousands; they would fill the limit and cost CPU). Older nft
        // without `-t` fails; then once without
        let run = |args: &[&str]| tyrosd_core::cmd::output(Command::new(p).args(args), CALL_LIMIT, 4 << 20);
        let first = run(&["-t", "list", "ruleset"]);
        let first = match first {
            Some(o) if !o.status.success() && started.elapsed() < TOTAL_BUDGET - CALL_LIMIT => run(&["list", "ruleset"]),
            o => o,
        };
        match first {
            Some(o) if o.status.success() && !o.truncated => {
                let f = parse_nft_ruleset(&o.text(), ipt_ok);
                for (c, n) in &f.by_cat {
                    total.add(c, *n);
                }
                got = true;
                total.src = if ipt_ok { "iptables-save+nft".into() } else { "nft".into() };
            }
            Some(o) if o.truncated => cut = true,
            Some(_) => denied = true,
            None => cut = true,
        }
    }
    let st = if cut && !got {
        "unsupported"
    } else if got && !cut {
        "ok"
    } else if got {
        // one source complete, the other too large: the sum is a lower bound; report it as read, the source says which
        "ok"
    } else if denied {
        "no_permission"
    } else {
        "unsupported"
    };
    (total, st)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SNMP: &str = "Ip: Forwarding DefaultTTL InReceives\nIp: 1 64 100\nIcmp: InMsgs\nIcmp: 3\nTcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors\nTcp: 1 200 120000 -1 10 20 7 3 4 500 400 1 0 500 0\nUdp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors\nUdp: 9 42 0 9 0 0 0 0 0\n";

    #[test]
    fn kconfig_values() {
        let t = "CONFIG_NF_TABLES=y
CONFIG_NF_CT=m
# CONFIG_NFT_X is not set
";
        assert_eq!(kconfig_value(t, "CONFIG_NF_TABLES"), Some(true));
        assert_eq!(kconfig_value(t, "CONFIG_NF_CT"), Some(false));
        assert_eq!(kconfig_value(t, "CONFIG_NFT_X"), Some(false));
        assert_eq!(kconfig_value(t, "CONFIG_NOPE"), None);
        assert_eq!(kconfig_value("CONFIG_NF_TABLES_IPV4=y
", "CONFIG_NF_TABLES"), None);
    }

    #[test]
    fn snmp() {
        assert_eq!(parse_snmp(SNMP), Some((500, 7, 42)));
        assert_eq!(parse_snmp(""), None);
        assert_eq!(parse_snmp("Tcp: A\nTcp: 1\n"), None);
    }

    const CHAIN: &str = r#"{"nftables":[{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}},{"chain":{"family":"inet","table":"tyrosec","name":"input","handle":2,"type":"filter","hook":"input","prio":-5,"policy":"accept"}},{"rule":{"family":"inet","table":"tyrosec","chain":"input","handle":4,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@block4"}},{"counter":{"packets":1300,"bytes":146000}},{"drop":null}]}},{"rule":{"family":"inet","table":"tyrosec","chain":"input","handle":5,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip6","field":"saddr"}},"right":"@block6"}},{"counter":{"packets":7,"bytes":700}},{"drop":null}]}}]}"#;

    #[test]
    fn own_chain() {
        assert_eq!(parse_own_chain(CHAIN), Some((1307, 2, vec![4, 5])));
        // rules without a counter (not migrated yet) count as "no counting rule"
        let old = r#"{"nftables":[{"rule":{"handle":4,"expr":[{"match":{"right":"@block4"}},{"drop":null}]}}]}"#;
        assert_eq!(parse_own_chain(old), Some((0, 0, vec![])));
        assert_eq!(parse_own_chain("not json"), None);
        assert_eq!(parse_own_chain("{}"), None);
    }

    #[test]
    fn iptables_save_policy_and_categories() {
        let t = "# Generated by iptables-save v1.8.10\n*filter\n:INPUT DROP [400:24000]\n:FORWARD DROP [3:180]\n:OUTPUT DROP [999:9]\n:ufw-user-input - [0:0]\n[12:720] -A INPUT -j ufw-before-input\n[3:180] -A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT\n[7:420] -A ufw-reject-input -j REJECT --reject-with icmp-port-unreachable\n[5:300] -A f2b-sshd -s 198.51.100.4/32 -j REJECT --reject-with icmp-port-unreachable\n[2:120] -A f2b-sshd -s 198.51.100.5/32 -j DROP\n[9:540] -A DOCKER-ISOLATION-STAGE-2 -o docker0 -j DROP\n[1:60] -A INPUT -s 203.0.113.9/32 -m comment --comment tyrosec -j DROP\n[4:240] -A INPUT -p tcp --dport 8080 -j DROP\n[50:50] -A OUTPUT -d 198.51.100.1/32 -j DROP\n[8:8] -A INPUT -j LOG\nCOMMIT\n";
        let f = parse_iptables_save(t);
        assert_eq!(f.by_cat.get("policy"), Some(&403), "INPUT + FORWARD policy DROP, not OUTPUT");
        assert_eq!(f.by_cat.get("ufw"), Some(&7));
        assert_eq!(f.by_cat.get("fail2ban"), Some(&7));
        assert_eq!(f.by_cat.get("docker"), Some(&9));
        assert_eq!(f.by_cat.get("other"), Some(&4), "own tyrosec rule, OUTPUT and LOG are not counted");
        assert_eq!(f.total, 403 + 7 + 7 + 9 + 4);
        // policy ACCEPT counts nothing
        assert_eq!(parse_iptables_save(":INPUT ACCEPT [90:9000]\n").total, 0);
        assert_eq!(parse_iptables_save("garbage\n[x] -A\n:\n").total, 0);
    }

    #[test]
    fn nft_ruleset_native_and_wrapper_tables() {
        let t = "table inet tyrosec {\n\tchain input {\n\t\tip saddr @block4 counter packets 1300 bytes 146000 drop\n\t}\n}\ntable inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\ttcp dport 22 counter packets 100 bytes 1 accept\n\t\tip saddr 198.51.100.1 counter packets 11 bytes 660 drop\n\t\tcounter packets 6 bytes 360 reject with icmp type port-unreachable\n\t}\n}\ntable ip filter {\n\tchain INPUT {\n\t\tcounter packets 50 bytes 3000 drop\n\t}\n\tchain DOCKER {\n\t\tcounter packets 5 bytes 3 drop\n\t}\n}\ntable inet f2b-table {\n\tchain f2b-chain {\n\t\tip saddr @addr-set-sshd counter packets 4 bytes 240 drop\n\t}\n}\n";
        let with = parse_nft_ruleset(t, true);
        assert_eq!(with.by_cat.get("other"), Some(&17), "inet filter drop 11 + reject 6; the wrapper table `ip filter` is skipped");
        assert_eq!(with.by_cat.get("fail2ban"), Some(&4));
        assert_eq!(with.by_cat.get("docker"), None);
        assert_eq!(with.total, 21);
        let without = parse_nft_ruleset(t, false);
        assert_eq!(without.by_cat.get("docker"), Some(&5));
        assert_eq!(without.total, 21 + 50 + 5);
        assert!(!without.by_cat.contains_key("tyrosec"));
    }

    #[test]
    fn category_limit() {
        let mut f = Foreign::default();
        for i in 0..40 {
            f.add(&format!("c{i}"), 1);
        }
        assert!(f.by_cat.len() <= 17, "{}", f.by_cat.len());
        assert_eq!(f.total, 40);
    }

    #[test]
    fn off_switch_returns_nothing() {
        set_enabled(false);
        assert!(Reader::default().sample().is_none());
        set_enabled(true);
    }
}
