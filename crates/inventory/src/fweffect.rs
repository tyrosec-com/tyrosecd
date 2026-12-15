//! Does the host firewall really protect incoming traffic? (0.9.17, plan L3)
//!
//! `Firewall::active` only says that rules exist. A host with `INPUT ACCEPT`, Docker chains and a few per-address
//! blocks (fail2ban style) has rules but protects nothing. This module judges the text the inventory already reads
//! (`iptables-save`, `nft list ruleset`, `firewall-cmd --list-all`, the ufw settings) and answers:
//!
//! * `Some(true)`  – default policy of INPUT is drop/reject, or the chain ends in an unconditional drop/reject
//! * `Some(false)` – everything not blocked explicitly is let in (policy accept, and no drop/reject rule in INPUT
//!   other than blocks of single addresses, INVALID packets or ICMP)
//! * `None`        – cannot tell (unreadable, cut, only port-specific blocks, or a drop/reject rule with an interface,
//!   protocol, state or other match, e.g. `-i eth0 -j DROP`, `-p tcp -j DROP`, `--state NEW -j DROP`): never claim
//!   "false" then (found in the review of 0.9.17: these are real, effective firewalls)
//!
//! Pure functions on text, no commands, no regular expressions, no allocations beyond small vectors.

use std::collections::BTreeMap;

/// (effective, reason) – the reason is a short English code for the central
pub type Verdict = (Option<bool>, &'static str);

/// `run()` in lib.rs cuts helper output at 8 MiB: a cut text hides the end of the chain
const CUT: usize = (8 << 20) - 1;

const BUILTIN_TARGETS: [&str; 10] = ["ACCEPT", "DROP", "REJECT", "RETURN", "LOG", "QUEUE", "NFQUEUE", "MASQUERADE", "SNAT", "DNAT"];

/// ufw / firewalld style default: `deny`/`drop`/`reject` incoming protects, `accept`/`allow` does not
pub fn from_policy(policy: &str) -> Verdict {
    match policy.trim().trim_matches('"').to_ascii_lowercase().as_str() {
        "drop" | "reject" | "deny" => (Some(true), "default_deny"),
        "accept" | "allow" => (Some(false), "policy_accept"),
        _ => (None, "unknown"),
    }
}

/// Split at white space, but keep `"quoted text"` together (comments can contain `-j ACCEPT` or similar)
fn tokens(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut start, mut quoted) = (None, false);
    for (i, c) in line.char_indices() {
        if c == '"' {
            quoted = !quoted;
            if start.is_none() {
                start = Some(i);
            }
        } else if c.is_whitespace() && !quoted {
            if let Some(s) = start.take() {
                out.push(&line[s..i]);
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }
    if let Some(s) = start {
        out.push(&line[s..]);
    }
    out
}

#[derive(Debug, PartialEq, Clone, Copy)]
enum Kind {
    /// unconditional `-j DROP|REJECT`
    CatchDeny,
    /// unconditional jump to a user chain (the target is in `Rule::target`)
    CatchJump,
    /// drop/reject for an address only (blocklist, fail2ban)
    Blocklist,
    /// drop/reject with a port match
    PortDeny,
    /// drop/reject with an interface, protocol, state or other match: may well close the chain, so no verdict "open"
    PartialDeny,
    Other,
}

#[derive(Debug)]
struct Rule<'a> {
    kind: Kind,
    target: &'a str,
    /// no match at all (only the target)
    bare: bool,
}

/// `-s 0.0.0.0/0` and the like match everything
fn wide_addr(v: &str) -> bool {
    matches!(v, "0.0.0.0/0" | "0/0" | "::/0" | "0.0.0.0/0.0.0.0")
}

/// state list of only INVALID/UNTRACKED packets: a hygiene rule, not a closing rule
fn weak_states(v: &str) -> bool {
    !v.is_empty() && v.split(',').all(|x| matches!(x.trim_start_matches('!'), "INVALID" | "UNTRACKED"))
}

/// Classify the part of an `-A <chain> …` line after the chain name
fn classify<'a>(t: &[&'a str]) -> Rule<'a> {
    let (mut target, mut addr, mut port, mut other, mut weak) = ("", false, false, false, false);
    let mut i = 0;
    while i < t.len() {
        match t[i] {
            "-j" | "-g" | "--jump" | "--goto" => {
                target = t.get(i + 1).copied().unwrap_or("");
                i += 1;
            }
            "-m" | "--match" => {
                match t.get(i + 1).copied().unwrap_or("") {
                    // comment: harmless, its text is skipped with the next token pair
                    "comment" => i += 3,
                    // the state options follow as their own tokens (`--state`, `--ctstate`)
                    "state" | "conntrack" => i += 1,
                    // ipset blocklist: address only
                    "set" => {
                        addr = true;
                        i += 1;
                    }
                    "multiport" | "tcp" | "udp" | "sctp" | "dccp" => {
                        // the port options follow as their own tokens
                        i += 1;
                    }
                    _ => {
                        other = true;
                        i += 1;
                    }
                }
            }
            "--reject-with" | "--match-set" | "--set" => i += 1,
            "-s" | "--source" | "-d" | "--destination" => {
                if !wide_addr(t.get(i + 1).copied().unwrap_or("")) || (i > 0 && t[i - 1] == "!") {
                    addr = true;
                }
                i += 1;
            }
            "--state" | "--ctstate" => {
                if weak_states(t.get(i + 1).copied().unwrap_or("")) {
                    weak = true;
                } else {
                    other = true;
                }
                i += 1;
            }
            "!" => {}
            "--dport" | "--dports" | "--destination-port" | "--destination-ports" | "--sport" | "--sports" | "--source-port" | "--source-ports" => {
                port = true;
                i += 1;
            }
            "-p" | "--protocol" => {
                // `-p tcp` alone does not limit to ports but is no catch-all either; icmp only is no closing rule
                match t.get(i + 1).copied().unwrap_or("") {
                    "icmp" | "icmpv6" | "ipv6-icmp" | "1" | "58" => weak = true,
                    "all" | "0" => {}
                    _ => other = true,
                }
                i += 1;
            }
            "-f" => weak = true,
            "-i" | "--in-interface" | "-o" | "--out-interface" => {
                other = true;
                i += 1;
            }
            x if x.starts_with('-') => {
                other = true;
            }
            _ => {}
        }
        i += 1;
    }
    let deny = matches!(target, "DROP" | "REJECT");
    let bare = !addr && !port && !other && !weak;
    let kind = if target.is_empty() {
        Kind::Other
    } else if deny && bare {
        Kind::CatchDeny
    } else if deny && port {
        Kind::PortDeny
    } else if deny && other {
        Kind::PartialDeny
    } else if deny && addr {
        Kind::Blocklist
    } else if !deny && !BUILTIN_TARGETS.contains(&target) && !addr && !port && !other {
        Kind::CatchJump
    } else {
        Kind::Other
    };
    Rule { kind, target, bare }
}

/// Filter table of `iptables-save`: policies, user chains (name → rule count) and the rules per chain in order
struct Filter<'a> {
    policy: BTreeMap<&'a str, &'a str>,
    chains: BTreeMap<&'a str, usize>,
    rules: BTreeMap<&'a str, Vec<Vec<&'a str>>>,
}

fn filter_table(s: &str) -> Option<Filter<'_>> {
    let mut f = Filter { policy: BTreeMap::new(), chains: BTreeMap::new(), rules: BTreeMap::new() };
    let mut in_filter = false;
    let mut seen = false;
    for l in s.lines() {
        if let Some(t) = l.strip_prefix('*') {
            in_filter = t.trim() == "filter";
            seen |= in_filter;
        } else if l.starts_with("COMMIT") {
            in_filter = false;
        } else if in_filter {
            if let Some(c) = l.strip_prefix(':') {
                let mut w = c.split_whitespace();
                if let (Some(name), Some(pol)) = (w.next(), w.next()) {
                    f.policy.insert(name, pol);
                    if pol == "-" {
                        f.chains.entry(name).or_insert(0);
                    }
                }
            } else if l.starts_with("-A ") {
                let t = tokens(l);
                if t.len() >= 2 {
                    *f.chains.entry(t[1]).or_insert(0) += 1;
                    f.rules.entry(t[1]).or_default().push(t[2..].to_vec());
                }
            }
        }
    }
    seen.then_some(f)
}

/// Does the chain drop/reject everything that gets to its end? `Some(true)`: an unconditional drop/reject is reached (rules
/// after it, e.g. a LOG rule, never run); `Some(false)`: an unconditional accept comes first; `None`: falls through.
fn closes(f: &Filter, chain: &str, depth: u8) -> Option<bool> {
    for raw in f.rules.get(chain)? {
        let r = classify(raw);
        match r.kind {
            Kind::CatchDeny => return Some(true),
            Kind::CatchJump if depth < 4 => {
                if let Some(v) = closes(f, r.target, depth + 1) {
                    return Some(v);
                }
            }
            _ if r.bare && r.target == "ACCEPT" => return Some(false),
            _ => {}
        }
    }
    None
}

/// Policy of the INPUT chain in the filter table (`DROP`, `ACCEPT`); `None` without a filter table in the text.
/// The nat/mangle tables list an INPUT chain too (always ACCEPT) – taking the first `:INPUT` line of the whole text
/// reported "accept" for hosts with Docker and `-P INPUT DROP` (found in the container test of 0.9.17).
pub fn input_policy(s: &str) -> Option<&str> {
    filter_table(s)?.policy.get("INPUT").copied()
}

/// `iptables-save` (legacy or the nft wrapper): the filter table decides
pub fn iptables(s: &str) -> Verdict {
    if s.len() >= CUT || !s.contains('*') {
        return (None, "unreadable");
    }
    let Some(f) = filter_table(s) else { return (Some(false), "policy_accept") };
    match f.policy.get("INPUT").copied().unwrap_or("ACCEPT") {
        "DROP" | "REJECT" => return (Some(true), "default_deny"),
        "ACCEPT" => {}
        _ => return (None, "unknown"),
    }
    if closes(&f, "INPUT", 0) == Some(true) {
        return (Some(true), "catch_all_drop");
    }
    // jumps into chains without any rule (ufw switched off keeps `-A INPUT -j ufw-before-input` and empty chains) do nothing
    let empty_jump = |r: &Rule| r.kind == Kind::CatchJump && f.chains.get(r.target).copied().unwrap_or(0) == 0;
    let direct: Vec<Rule> = f.rules.get("INPUT").map(|v| v.iter().map(|r| classify(r)).filter(|r| !empty_jump(r)).collect()).unwrap_or_default();
    if direct.iter().any(|r| r.kind == Kind::PortDeny) {
        // some ports are blocked, the rest is open: not "no firewall", not "protected" either
        return (None, "partial");
    }
    if direct.iter().any(|r| r.kind == Kind::PartialDeny) {
        // a drop/reject with an interface/protocol/state match: it may be the closing rule of a real firewall
        return (None, "partial");
    }
    let docker = f.chains.keys().any(|c| c.starts_with("DOCKER"));
    let user_chains: Vec<(&&str, &usize)> = f.chains.iter().filter(|(c, _)| !matches!(**c, "INPUT" | "FORWARD" | "OUTPUT") && !c.starts_with("DOCKER")).collect();
    if direct.is_empty() {
        if !user_chains.is_empty() && user_chains.iter().all(|(_, n)| **n == 0) {
            return (Some(false), "empty_chains");
        }
        return (Some(false), if docker { "docker_only" } else { "policy_accept" });
    }
    if direct.iter().all(|r| matches!(r.kind, Kind::Blocklist | Kind::CatchJump | Kind::Other) && r.target != "ACCEPT") {
        return (Some(false), if docker { "docker_only" } else { "blocklist_only" });
    }
    (Some(false), "policy_accept")
}

/// One nft base chain of the input hook
struct NftChain<'a> {
    family: &'a str,
    table: &'a str,
    policy_deny: bool,
    hook_input: bool,
    rules: Vec<Vec<&'a str>>,
}

/// Rule words without the bookkeeping (`counter packets 0 bytes 0`, `comment "…"`, `;`)
fn nft_words<'a>(line: &'a str) -> Vec<&'a str> {
    let t = tokens(line);
    let mut out = Vec::new();
    let mut i = 0;
    while i < t.len() {
        match t[i] {
            "counter" => {}
            "packets" | "bytes" | "comment" => i += 1,
            x => out.push(x.trim_end_matches(';')),
        }
        i += 1;
    }
    out
}

/// A rule that only drops/rejects. Newer nft prints targets of the iptables-nft wrapper it cannot translate as `xt target "REJECT"`.
fn nft_catch_deny(w: &[&str]) -> bool {
    matches!(w.first(), Some(&"drop") | Some(&"reject")) || (w.len() == 3 && w[0] == "xt" && w[1] == "target" && matches!(w[2], "\"DROP\"" | "\"REJECT\""))
}

#[derive(PartialEq, Debug)]
enum NftDeny {
    No,
    /// no match (or `ip saddr 0.0.0.0/0`)
    Catch,
    /// address-only block
    Blocklist,
    /// INVALID packets or ICMP only
    Weak,
    /// interface, protocol, state or other match
    Partial,
}

fn nft_deny_kind(w: &[&str]) -> NftDeny {
    let Some(mut idx) = w.iter().position(|x| matches!(*x, "drop" | "reject" | "\"DROP\"" | "\"REJECT\"")) else { return NftDeny::No };
    if w[idx].starts_with('"') && idx >= 2 && w[idx - 1] == "target" && w[idx - 2] == "xt" {
        idx -= 2;
    }
    // log statements in front of the verdict do not limit it
    let mut pre: Vec<&str> = Vec::new();
    let mut k = 0;
    while k < idx {
        match w[k] {
            "log" => {}
            "prefix" | "level" | "group" | "flags" | "snaplen" if pre.is_empty() || w[..k].contains(&"log") => k += 1,
            x => pre.push(x),
        }
        k += 1;
    }
    if pre.is_empty() {
        return NftDeny::Catch;
    }
    let addr_only = matches!(pre[0], "ip" | "ip6") && matches!(pre.get(1), Some(&"saddr") | Some(&"daddr")) && !pre.iter().any(|x| matches!(*x, "iif" | "iifname" | "oif" | "oifname" | "ct" | "tcp" | "udp" | "meta" | "icmp" | "icmpv6" | "fib" | "limit" | "dport" | "sport"));
    if addr_only {
        return if pre.len() == 3 && wide_addr(pre[2]) { NftDeny::Catch } else { NftDeny::Blocklist };
    }
    if pre.len() >= 3 && pre[0] == "ct" && pre[1] == "state" && pre[2..].iter().all(|x| matches!(x.trim_matches(|c| c == '{' || c == '}' || c == ','), "" | "invalid" | "untracked")) {
        return NftDeny::Weak;
    }
    if matches!(pre[0], "icmp" | "icmpv6") || pre.iter().take(3).eq(["meta", "l4proto", "icmp"].iter()) {
        return NftDeny::Weak;
    }
    NftDeny::Partial
}

/// Does the rule end in a drop/reject (with whatever matches before)?
fn nft_denies(w: &[&str]) -> bool {
    w.iter().any(|x| matches!(*x, "drop" | "reject" | "\"DROP\"" | "\"REJECT\""))
}

/// `nft list ruleset`: an input chain (families `ip` and `inet` filter IPv4) with policy drop, or one that ends in `drop`/`reject`
pub fn nft(s: &str) -> Verdict {
    if s.len() >= CUT || s.trim().is_empty() {
        return (None, "unreadable");
    }
    let mut chains: BTreeMap<(&str, &str, &str), NftChain> = BTreeMap::new();
    let (mut family, mut table, mut cur): (&str, &str, Option<(&str, &str, &str)>) = ("", "", None);
    for l in s.lines() {
        let t = l.trim();
        if let Some(r) = t.strip_prefix("table ") {
            let mut w = r.split_whitespace();
            family = w.next().unwrap_or("");
            table = w.next().unwrap_or("");
            cur = None;
        } else if let Some(r) = t.strip_prefix("chain ") {
            let name = r.split_whitespace().next().unwrap_or("");
            let key = (family, table, name);
            chains.insert(key, NftChain { family, table, policy_deny: false, hook_input: false, rules: Vec::new() });
            cur = Some(key);
        } else if t == "}" {
            cur = None;
        } else if let Some(key) = cur {
            if let Some(c) = chains.get_mut(&key) {
                if t.starts_with("type ") && t.contains("hook ") {
                    c.hook_input = t.contains("hook input");
                    c.policy_deny = t.contains("policy drop") || t.contains("policy reject");
                } else if !t.is_empty() {
                    c.rules.push(nft_words(t));
                }
            }
        }
    }
    // `Some(true)`: an unconditional drop/reject is reached (a LOG rule after it never runs); `Some(false)`: accepted first
    fn closes(chains: &BTreeMap<(&str, &str, &str), NftChain>, c: &NftChain, depth: u8) -> Option<bool> {
        for w in &c.rules {
            if nft_catch_deny(w) || nft_deny_kind(w) == NftDeny::Catch {
                return Some(true);
            }
            if w.as_slice() == ["accept"] {
                return Some(false);
            }
            if w.len() == 2 && w[0] == "jump" && depth < 4 {
                if let Some(n) = chains.get(&(c.family, c.table, w[1])) {
                    if let Some(v) = closes(chains, n, depth + 1) {
                        return Some(v);
                    }
                }
            }
        }
        None
    }
    let inputs: Vec<&NftChain> = chains.values().filter(|c| c.hook_input && matches!(c.family, "ip" | "inet")).collect();
    if inputs.is_empty() {
        return (Some(false), "policy_accept");
    }
    if inputs.iter().any(|c| c.policy_deny) {
        return (Some(true), "default_deny");
    }
    if inputs.iter().any(|c| closes(&chains, c, 0) == Some(true)) {
        return (Some(true), "catch_all_drop");
    }
    let any_port_deny = inputs.iter().any(|c| c.rules.iter().any(|w| nft_denies(w) && w.iter().any(|x| x.contains("dport"))));
    if any_port_deny || inputs.iter().any(|c| c.rules.iter().any(|w| nft_deny_kind(w) == NftDeny::Partial)) {
        return (None, "partial");
    }
    let docker = chains.keys().any(|k| k.2.starts_with("DOCKER"));
    let any_accept = inputs.iter().any(|c| c.rules.iter().any(|w| w.contains(&"accept")));
    let any_rule = inputs.iter().any(|c| !c.rules.is_empty());
    if any_accept || (!any_rule && !docker) {
        (Some(false), "policy_accept")
    } else if docker {
        (Some(false), "docker_only")
    } else {
        (Some(false), "blocklist_only")
    }
}

/// `firewall-cmd --list-all`: target of the zone (`default` rejects what is not allowed; `ACCEPT` lets everything in)
pub fn firewalld(list_all: &str) -> Verdict {
    for l in list_all.lines() {
        if let Some(v) = l.trim().strip_prefix("target:") {
            return match v.trim() {
                "ACCEPT" => (Some(false), "policy_accept"),
                "default" | "REJECT" | "%%REJECT%%" | "DROP" => (Some(true), "default_deny"),
                _ => (None, "unknown"),
            };
        }
    }
    (None, "unknown")
}

/// ufw is installed but switched off: the more useful reason for "no filter in the kernel"
pub fn ufw_off_reason(v: Verdict, ufw_conf: &str) -> Verdict {
    let off = ufw_conf.lines().any(|l| l.trim().eq_ignore_ascii_case("ENABLED=no"));
    match v {
        (Some(false), "policy_accept") | (Some(false), "empty_chains") | (Some(false), "blocklist_only") if off => (Some(false), "ufw_inactive"),
        x => x,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Case (a): Ubuntu 20.04, ufw inactive, Docker chains, single-address blocks (documentation addresses)
    fn case_a() -> String {
        let mut s = String::from(
            "# Generated by iptables-save\n*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n:DOCKER - [0:0]\n:DOCKER-ISOLATION-STAGE-1 - [0:0]\n:DOCKER-ISOLATION-STAGE-2 - [0:0]\n:DOCKER-USER - [0:0]\n",
        );
        for i in 1..=60 {
            s.push_str(&format!("-A INPUT -s 198.51.100.{i}/32 -j DROP\n"));
        }
        s.push_str("-A FORWARD -j DOCKER-USER\n-A FORWARD -j DOCKER-ISOLATION-STAGE-1\n-A FORWARD -o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A FORWARD -o docker0 -j DOCKER\n-A DOCKER-USER -j RETURN\nCOMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\nCOMMIT\n");
        s
    }

    /// Case (b): Debian 10, ufw inactive, empty ufw chains
    const CASE_B: &str = "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:ufw-after-forward - [0:0]\n:ufw-after-input - [0:0]\n:ufw-before-input - [0:0]\n:ufw-before-forward - [0:0]\n:ufw-reject-input - [0:0]\n-A INPUT -j ufw-before-input\n-A INPUT -j ufw-after-input\n-A INPUT -j ufw-reject-input\n-A FORWARD -j ufw-before-forward\n-A FORWARD -j ufw-after-forward\nCOMMIT\n";

    #[test]
    fn real_cases_are_not_effective() {
        assert_eq!(iptables(&case_a()), (Some(false), "docker_only"));
        assert_eq!(iptables(CASE_B), (Some(false), "empty_chains"));
        assert_eq!(ufw_off_reason(iptables(CASE_B), "ENABLED=no\nLOGLEVEL=low\n"), (Some(false), "ufw_inactive"));
        assert_eq!(ufw_off_reason(iptables(&case_a()), "ENABLED=no\n").1, "docker_only", "docker reason stays");
        assert_eq!(ufw_off_reason(iptables(CASE_B), "ENABLED=yes\n").1, "empty_chains");
    }

    #[test]
    fn iptables_effective_firewalls() {
        assert_eq!(iptables("*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\nCOMMIT\n"), (Some(true), "default_deny"));
        assert_eq!(iptables("*filter\n:INPUT DROP [0:0]\nCOMMIT\n"), (Some(true), "default_deny"));
        // CentOS 7 default: ACCEPT policy closed by REJECT at the end
        let c7 = "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT\n-A INPUT -p icmp -j ACCEPT\n-A INPUT -i lo -j ACCEPT\n-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\nCOMMIT\n";
        assert_eq!(iptables(c7), (Some(true), "catch_all_drop"));
        // the catch-all with a comment is still one; a comment that mentions DROP in a normal rule is not
        assert_eq!(iptables("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -m comment --comment \"final\" -j DROP\nCOMMIT\n").0, Some(true));
        assert_eq!(iptables("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 22 -m comment --comment \"x -j DROP\" -j ACCEPT\nCOMMIT\n"), (Some(false), "policy_accept"));
        // closing jump to a user chain that ends in DROP
        assert_eq!(iptables("*filter\n:INPUT ACCEPT [0:0]\n:BLOCK - [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -j BLOCK\n-A BLOCK -j DROP\nCOMMIT\n").0, Some(true));
        // closing jump to a chain that returns
        assert_eq!(iptables("*filter\n:INPUT ACCEPT [0:0]\n:f2b - [0:0]\n-A INPUT -j f2b\n-A f2b -s 192.0.2.7/32 -j REJECT\n-A f2b -j RETURN\nCOMMIT\n").0, Some(false));
        // jump loop cannot hang
        assert_eq!(iptables("*filter\n:INPUT ACCEPT [0:0]\n:A - [0:0]\n-A INPUT -j A\n-A A -j A\nCOMMIT\n").0, Some(false));
    }

    #[test]
    fn iptables_edge_cases() {
        // accept rules without a close: open
        assert_eq!(iptables("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n"), (Some(false), "policy_accept"));
        // only port blocks: unknown, not "false"
        assert_eq!(iptables("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp -m multiport --dports 3306,6379 -j DROP\nCOMMIT\n"), (None, "partial"));
        // INVALID drop and an interface-limited drop are not a firewall either way
        assert_eq!(iptables("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -m conntrack --ctstate INVALID -j DROP\nCOMMIT\n").0, Some(false));
        // only the nat table
        assert_eq!(iptables("*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n"), (Some(false), "policy_accept"));
        // empty / cut / nonsense
        assert_eq!(iptables(""), (None, "unreadable"));
        assert_eq!(iptables("iptables-save: permission denied\n"), (None, "unreadable"));
        assert_eq!(iptables(&"x".repeat(CUT)), (None, "unreadable"));
        // ipset blocklist is address-only
        assert_eq!(iptables("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -m set --match-set bad src -j DROP\nCOMMIT\n"), (Some(false), "blocklist_only"));
        // drop in FORWARD / other tables does not count
        assert_eq!(iptables("*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n-A FORWARD -j DROP\nCOMMIT\n").0, Some(false));
    }

    #[test]
    fn nft_cases() {
        let drop = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\ttcp dport 22 accept\n\t}\n}\n";
        assert_eq!(nft(drop), (Some(true), "default_deny"));
        let accept_close = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t\ttcp dport 22 accept\n\t\tcounter packets 4 bytes 240 reject with icmpx type admin-prohibited\n\t}\n}\n";
        assert_eq!(nft(accept_close), (Some(true), "catch_all_drop"));
        let accept_open = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t\ttcp dport 22 accept\n\t}\n}\n";
        assert_eq!(nft(accept_open), (Some(false), "policy_accept"));
        // iptables-nft wrapper with Docker and address blocks
        let docker = "table ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tip saddr 198.51.100.4 counter packets 0 bytes 0 drop\n\t}\n\tchain FORWARD {\n\t\ttype filter hook forward priority filter; policy drop;\n\t\tcounter jump DOCKER-USER\n\t}\n\tchain DOCKER {\n\t}\n}\n";
        assert_eq!(nft(docker), (Some(false), "docker_only"));
        let port_block = "table inet f {\n\tchain input {\n\t\ttype filter hook input priority 0; policy accept;\n\t\ttcp dport { 3306, 6379 } drop\n\t}\n}\n";
        assert_eq!(nft(port_block), (None, "partial"));
        // jump to a chain that ends in drop
        let jump = "table inet f {\n\tchain input {\n\t\ttype filter hook input priority 0; policy accept;\n\t\ttcp dport 22 accept\n\t\tjump closer\n\t}\n\tchain closer {\n\t\tdrop\n\t}\n}\n";
        assert_eq!(nft(jump).0, Some(true));
        // IPv6-only input chain does not protect IPv4; FORWARD policy drop does not count
        let v6 = "table ip6 f {\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t}\n}\n";
        assert_eq!(nft(v6), (Some(false), "policy_accept"));
        let fwd = "table ip f {\n\tchain input {\n\t\ttype filter hook input priority 0; policy accept;\n\t}\n\tchain fwd {\n\t\ttype filter hook forward priority 0; policy drop;\n\t}\n}\n";
        assert_eq!(nft(fwd).0, Some(false));
        assert_eq!(nft("").0, None);
    }

    /// Review 0.9.17 (H2): firewalls that do work must never be judged "open" (`Some(false)`)
    #[test]
    fn closing_drop_with_a_match_is_not_judged_open() {
        let ipt = |rules: &str| iptables(&format!("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT\n{rules}COMMIT\n"));
        for r in [
            "-A INPUT -i eth0 -j DROP\n",
            "-A INPUT -p tcp -j DROP\n-A INPUT -p udp -j DROP\n",
            "-A INPUT -m state --state NEW -j DROP\n",
            "-A INPUT -m conntrack --ctstate NEW,RELATED -j REJECT\n",
            "-A INPUT -i eth0 -p tcp -m state --state NEW -j REJECT --reject-with tcp-reset\n",
        ] {
            assert_eq!(ipt(r).0, None, "{r}");
        }
        // unconditional drop that matches everything: protected, also followed by a LOG rule, also `-s 0.0.0.0/0`
        for r in ["-A INPUT -s 0.0.0.0/0 -j DROP\n", "-A INPUT -j DROP\n-A INPUT -j LOG\n", "-A INPUT -d 0.0.0.0/0 -j REJECT\n", "-A INPUT -m conntrack -j DROP\n"] {
            assert_eq!(ipt(r), (Some(true), "catch_all_drop"), "{r}");
        }
        // LOG before the closing drop
        assert_eq!(ipt("-A INPUT -j LOG --log-prefix x\n-A INPUT -j DROP\n").0, Some(true));
        // still open: only single-address blocks, INVALID hygiene, ICMP drop, drop in another chain
        for r in ["-A INPUT -s 198.51.100.7/32 -j DROP\n", "-A INPUT -m conntrack --ctstate INVALID -j DROP\n", "-A INPUT -p icmp -j DROP\n", "-A INPUT -m state --state INVALID -j DROP\n", ""] {
            assert_eq!(ipt(r).0, Some(false), "{r}");
        }
        // an unconditional accept before the drop: the drop never runs
        assert_eq!(iptables("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -j ACCEPT\n-A INPUT -j DROP\nCOMMIT\n").0, Some(false));
        // the same closing rules in nft
        let n = |rules: &str| nft(&format!("table inet filter {{\n\tchain input {{\n\t\ttype filter hook input priority filter; policy accept;\n\t\ttcp dport 22 accept\n{rules}\t}}\n}}\n"));
        for r in ["\t\tiifname != \"lo\" drop\n", "\t\tct state new drop\n", "\t\tiifname \"eth0\" counter packets 1 bytes 2 reject\n", "\t\tmeta l4proto tcp drop\n"] {
            assert_eq!(n(r).0, None, "{r}");
        }
        for r in ["\t\tdrop\n\t\tlog prefix \"x\"\n", "\t\tlog prefix \"x\" drop\n", "\t\tip saddr 0.0.0.0/0 drop\n"] {
            assert_eq!(n(r), (Some(true), "catch_all_drop"), "{r}");
        }
        for r in ["", "\t\tip saddr 198.51.100.4 drop\n", "\t\tct state invalid drop\n", "\t\tip saddr @bad drop\n"] {
            assert_eq!(n(r).0, Some(false), "{r}");
        }
    }

    #[test]
    fn nft_wrapper_xt_target() {
        let c = "table ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t\txt match \"conntrack\" counter packets 0 bytes 0 accept\n\t\ttcp dport 22 counter packets 0 bytes 0 accept\n\t\tcounter packets 0 bytes 0 xt target \"REJECT\"\n\t}\n}\n";
        assert_eq!(nft(c), (Some(true), "catch_all_drop"));
        let m = "table ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tip saddr 192.0.2.1 xt target \"DROP\"\n\t}\n}\n";
        assert_eq!(nft(m).0, Some(false));
        let p = "table ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t\ttcp dport 3306 reject with tcp reset\n\t}\n}\n";
        assert_eq!(nft(p), (None, "partial"));
    }

    #[test]
    fn policy_comes_from_the_filter_table() {
        let both = "*nat\n:PREROUTING ACCEPT [0:0]\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\nCOMMIT\n";
        assert_eq!(input_policy(both), Some("DROP"));
        assert_eq!(iptables(both), (Some(true), "default_deny"));
        assert_eq!(input_policy(":INPUT DROP [0:0]\n"), None, "no filter table: caller falls back");
    }

    #[test]
    fn firewalld_and_ufw() {
        assert_eq!(firewalld("public (active)\n  target: default\n  services: ssh\n"), (Some(true), "default_deny"));
        assert_eq!(firewalld("trusted (active)\n  target: ACCEPT\n"), (Some(false), "policy_accept"));
        assert_eq!(firewalld("public\n  services: ssh\n"), (None, "unknown"));
        assert_eq!(from_policy("drop"), (Some(true), "default_deny"));
        assert_eq!(from_policy("DROP"), (Some(true), "default_deny"));
        assert_eq!(from_policy("\"ACCEPT\""), (Some(false), "policy_accept"));
        assert_eq!(from_policy("whatever"), (None, "unknown"));
    }
}
