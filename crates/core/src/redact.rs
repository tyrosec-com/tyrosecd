//! Redaction: masks secret values before a diff is produced.
//! Works line by line on bytes (Latin-1 safe: all patterns run in byte mode, `(?-u)`, so an invalid UTF-8 byte
//! in a value never stops a rule; the bytes outside of the masked value stay unchanged).
//!
//! Security review H6: default for all uploaded texts; assignments of the form `NAME=…`/`name: …` whose name
//! looks like a key/password/token (`APP_KEY`, `PrivateKey`, `client-key-data`, `PASSPHRASE` …) are masked up
//! to the end of the line – not just up to the first space.
//!
//! A1 (0.9.17): additionally `pass`/`pw` names, quoted values with spaces, YAML block scalars, Kubernetes Secrets,
//! `Authorization`/`Bearer`, DSN `user:pass@tcp(…)`, connection strings, docker `"auth"`, token formats with a
//! fixed prefix (AWS, GitHub, Stripe, Slack, …) and crypt hashes. Every pattern is narrow on purpose: an
//! over-masked file loses its rollback in the central server (note `redacted`).

use regex::bytes::Regex;
use std::borrow::Cow;
use std::sync::OnceLock;

pub const MASK: &[u8] = b"***REDACTED***";

/// Version of the redaction rules. The agent stores it in its local state; on a change the diff bases (which were
/// masked with the old rules and may contain a plaintext secret) are dropped, so the next change is sent as a full,
/// freshly masked content (`no_base`) – never as a diff against an old base.
pub const REDACT_VERSION: u64 = 2;

/// Name of a secret in front of a quoted value: `NAME_OLD` plus `pass` as a name segment (`DB_PASS`, `mail-pass`, `$pass`,
/// `'pass'`) – not `bypass`, `compass`, `pass_through`.
const NAME_Q: &str = r#"(?:(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|auth_?(?:token|key|pass)|[a-z0-9]*_key)[A-Za-z0-9_-]*|(?:[_.\-$]|(?:^|["'{\[,(;&?]))(?:pass))"#;

/// The names of 0.9.16 (rule 1 and comment lines: stock `;odbc.default_pw = Not yet implemented` in php.ini stays unchanged).
const NAME_OLD: &str = r#"(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|auth_?(?:token|key|pass)|[a-z0-9]*_key)[A-Za-z0-9_-]*"#;

/// Line is an assignment to a secret name → mask the value up to the end of the line.
/// Group 1 = everything up to and including the separator; the rest is replaced.
fn assignment() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r#"(?i-u)^(\s*(?:export\s+|set\s+|-\s+)?(?:["']?(?:[A-Za-z0-9_.\-]*(?:(?:key|bindpw|authtok|auth)|(?:passphrase|password|passwd|pwd|secret|token|psk|credentials?)[0-9]*)(?:[_.\-][A-Za-z0-9_.\-]*)?|(?:[A-Za-z0-9_.\-]*[_.\-])?pass)["']?\s*(?:=>|=|:)|[A-Za-z0-9_.\-]*[_.\-]pw(?:\s*=|:[ \t])|pw:[ \t])\s*)[^\s].*$"#,
        )
        .expect("Redaction-Regex")
    })
}

/// Configurations of the form "keyword whitespace value" (without `=`/`:`) – redis
/// (`requirepass`, `masterauth`), msmtp (`password`), keepalived (`auth_pass`), ldap.conf/nslcd (`bindpw`, `rootpwmodpw`),
/// sssd (`ldap_default_authtok`). Lowercase only (as they appear in the files) – prose like "Password …" is kept.
fn keyword_value() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r#"(?-u)^(\s*(?:requirepass|masterauth|password|passwd|auth_pass|bindpw|rootbindpw|rootpwmodpw|ldap_default_authtok|tls_key_pass|sasl_password|smtp_pass|secret)[ \t]+)[^\s].*$"#)
            .expect("Redaction-Regex")
    })
}

/// redis ACL: `user name on >plaintext #sha256 …` → mask passwords (`>…`, `<…`) and hashes (`#…`, `!…`)
fn redis_user() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r#"(?-u)(\s)([><#!])([^\s]+)"#).expect("Redaction-Regex"))
}

/// strongSwan/libreswan `ipsec.secrets`: `[ids] : PSK|RSA|ECDSA|EAP|XAUTH|… secret` → mask everything after the `:`
fn ipsec_secret() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r#"(?-u)^([^#]*?(?:^|\s):\s*)(?:PSK|RSA|ECDSA|BLISS|EAP|XAUTH|NTLM|P12|PKCS8|PKCS12|PIN|PPK)\b.*$"#).expect("Redaction-Regex")
    })
}

/// OpenVPN inline blocks with keys/credentials (`<key>`, `<tls-auth>`, `<tls-crypt>`, `<tls-crypt-v2>`,
/// `<secret>`, `<pkcs12>`, `<auth-user-pass>`, `<http-proxy-user-pass>`): replace the content entirely
const OVPN_BLOCKS: &[&str] = &["key", "tls-auth", "tls-crypt", "tls-crypt-v2", "secret", "pkcs12", "auth-user-pass", "http-proxy-user-pass"];

fn ovpn_open(body: &[u8]) -> Option<&'static str> {
    let t = trim(body);
    OVPN_BLOCKS.iter().copied().find(|b| t.len() == b.len() + 2 && t[0] == b'<' && &t[1..t.len() - 1] == b.as_bytes() && t[t.len() - 1] == b'>')
}

fn trim(b: &[u8]) -> &[u8] {
    let s = b.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(b.len());
    let e = b.iter().rposition(|c| !c.is_ascii_whitespace()).map(|i| i + 1).unwrap_or(s);
    &b[s..e.max(s)]
}

/// How a rule replaces its match.
#[derive(Clone, Copy)]
enum Mode {
    /// group 1 stays, group 2 is replaced, the group with the given number (closing character) is appended again
    Groups(Option<usize>),
    /// the whole match is replaced
    Whole,
    /// token formats: whole match, but only if no token character sits directly before/after (not inside Base64/words)
    Token,
}

// literals the rules cannot match without (cheap pre-check, see `Need`)
const L_MYSQL: &[&[u8]] = &[b"mysql", b"mariadb"];
const L_SSHPASS: &[&[u8]] = &[b"sshpass"];
const L_REQUIREPASS: &[&[u8]] = &[b"--requirepass"];
const L_CURL: &[&[u8]] = &[b"curl"];
const L_LONGOPT: &[&[u8]] = &[b"--pass", b"--token", b"--secret", b"--api-key", b"--apikey", b"--access-token", b"--auth-token", b"--client-secret"];
const L_OPENSSL: &[&[u8]] = &[b"openssl"];
const L_USERADD: &[&[u8]] = &[b"useradd", b"usermod"];
const L_PIPEPW: &[&[u8]] = &[b"sudo", b"kinit", b"passwd", b"su "];
const L_HTPASSWD: &[&[u8]] = &[b"htpasswd"];
const L_AUTHORIZATION: &[&[u8]] = &[b"authorization"];
const L_BEARER: &[&[u8]] = &[b"bearer"];
const L_IPSEC: &[&[u8]] = &[b"PSK", b"RSA", b"ECDSA", b"BLISS", b"EAP", b"XAUTH", b"NTLM", b"P12", b"PKCS", b"PIN", b"PPK"];
const L_AUTH: &[&[u8]] = &[b"\"auth\""];

/// Cheap pre-check, so the (more expensive) regex only runs on lines that can match.
#[derive(Clone, Copy)]
enum Need {
    Nothing,
    Byte(u8),
    /// connection string: `;` and at least two `=` on the line (`Server=db;Password=x;`) – not `password=a b` in shell
    ConnString,
    /// the line contains a word that can be part of a secret name (`pass`, `pwd`, `pw`, `secret`, `token`, `key`)
    Hint,
    /// the line contains `@tcp(`, `@udp(` … (DSN without scheme)
    Dsn,
    /// the line contains `define(` (any case)
    Define,
    /// the line contains one of the literals (case-sensitive)
    Any(&'static [&'static [u8]]),
    /// the same, ignoring ASCII case (literals in lower case)
    AnyCi(&'static [&'static [u8]]),
}

/// On which lines a rule runs (comment line = first character `#` or `;`).
#[derive(Clone, Copy, PartialEq)]
enum Scope {
    All,
    NotComment,
    Comment,
}

/// A pattern that is compiled on first use: rules whose pre-check never passes on a host (mysql, sshpass, curl, tokens …)
/// never cost the memory of their compiled program.
struct LazyRe {
    pat: String,
    cell: OnceLock<Regex>,
}

impl LazyRe {
    fn new(pat: &str) -> LazyRe {
        LazyRe { pat: pat.to_string(), cell: OnceLock::new() }
    }
    fn get(&self) -> &Regex {
        self.cell.get_or_init(|| Regex::new(&self.pat).expect("Redaction-Regex"))
    }
}

struct Rule {
    re: LazyRe,
    mode: Mode,
    need: Need,
    scope: Scope,
}

fn rules() -> &'static [Rule] {
    static R: OnceLock<Vec<Rule>> = OnceLock::new();
    R.get_or_init(|| {
        let g = |re: &str, close: Option<usize>, need: Need| Rule { re: LazyRe::new(re), mode: Mode::Groups(close), need, scope: Scope::All };
        let gs = |re: &str, close: Option<usize>, scope: Scope| Rule { re: LazyRe::new(re), mode: Mode::Groups(close), need: Need::Hint, scope };
        let w = |re: &str, mode: Mode, need: Need| Rule { re: LazyRe::new(re), mode, need, scope: Scope::All };
        let n = Need::Nothing;
        let tokens = [
            r#"A[KS]IA[0-9A-Z]{16}"#,
            r#"gh[pousr]_[A-Za-z0-9]{36,}"#,
            r#"github_pat_[A-Za-z0-9_]{22,}"#,
            r#"[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"#,
            r#"xox[abeoprs]-[A-Za-z0-9\-]{10,}"#,
            r#"hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+/[A-Za-z0-9]+"#,
            r#"glpat-[A-Za-z0-9_\-]{20,}"#,
            r#"npm_[A-Za-z0-9]{36}"#,
            r#"AIza[0-9A-Za-z_\-]{35}"#,
            r#"SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}"#,
            r#"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"#,
            r#"AGE-SECRET-KEY-1[A-Z0-9]{58}"#,
            r#"pypi-[A-Za-z0-9_\-]{50,}"#,
            r#"dop_v1_[a-f0-9]{64}"#,
        ]
        .join("|");
        vec![
            // 0: PHP define('DB_PASSWORD', 'value');  WordPress salts likewise (group 4 = closing quote)
            g(r#"(?i-u)(define\(\s*['"][A-Z_]*(PASSWORD|_KEY|_SALT|SECRET|TOKEN|PASSPHRASE)['"]\s*,\s*['"])([^'"]*)(['"])"#, Some(4), Need::Define),
            // quoted values (also with spaces/separators): "password": "a b c", 'pw' => 'x y', PASS="a b"
            gs(&format!(r#"(?i-u)({NAME_Q}['"]?\s*(?:=>|=|:)\s*")((?:[^"\\\s]|\\.)(?:[^"\\]|\\.)*)(")"#), Some(3), Scope::NotComment),
            gs(&format!(r#"(?i-u)({NAME_OLD}['"]?\s*(?:=>|=|:)\s*")((?:[^"\\\s]|\\.)(?:[^"\\]|\\.)*)(")"#), Some(3), Scope::Comment),
            gs(&format!(r#"(?i-u)({NAME_Q}['"]?\s*(?:=>|=|:)\s*')((?:[^'\\\s]|\\.)(?:[^'\\]|\\.)*)(')"#), Some(3), Scope::NotComment),
            gs(&format!(r#"(?i-u)({NAME_OLD}['"]?\s*(?:=>|=|:)\s*')((?:[^'\\\s]|\\.)(?:[^'\\]|\\.)*)(')"#), Some(3), Scope::Comment),
            // DSN without scheme: user:pass@tcp(host:3306)/db (Go MySQL driver and friends); anchored on `@proto(`
            g(r#"(?-u)(\b[A-Za-z0-9_.\-]{1,64}:)([^\s'"]{1,200})(@(?:tcp|udp|unix|pipe|memory|cloudsql)\()"#, Some(3), Need::Dsn),
            // KEY=value, key: value, "key" => "value" (in the middle of a line, e.g. PHP arrays)
            g(&format!(r#"(?i-u)({NAME_OLD}['"]?\s*(?:=>|=|:)\s*['"]?)([^'"\s,;]+)(['"]?)"#), Some(3), Need::Hint),
            // compact `pass=`/`_pass:` without spaces (DB_PASS=x in cron/unit lines, ?user=a&pass=x): not `$save_pass = false;`,
            // not CSS `.pass::before`; `pw` (REDIS_PW=x) only as `_pw=` – quoted 'pw'/"en_PW" are mime types/country codes
            g(r#"(?i-u)((?:[_\-]pass["']?[=:]|(?:^|[\s"'&?;])pass["']?=|_pw=)["']?)([^'"\s,;]+)(['"]?)"#, Some(3), Need::Hint),
            // URLs with credentials: scheme://user:pass@host
            g(r#"(?-u)([a-z][a-z0-9+.\-]*://[^:/\s]+:)([^@/\s]+)(@)"#, Some(3), Need::Byte(b'@')),
            // passwords on command lines (cron lines, unit files, scripts): `mysqldump -pSECRET`, `sshpass -p SECRET`,
            // `--requirepass SECRET`, `curl -u user:SECRET` (variable references `$PW` stay readable)
            g(r#"(?-u)(\b(?:mysql|mysqldump|mysqladmin|mysqlpump|mariadb|mariadb-dump|mariadb-admin)\s(?:[^\n|;&]*?\s)?-p)([^\s"'$`][^\s]*)"#, Some(3), Need::Any(L_MYSQL)),
            g(r#"(?-u)(\bsshpass\s+(?:-\S+\s+)*?-p\s*)([^\s"'$`]\S*)"#, Some(3), Need::Any(L_SSHPASS)),
            g(r#"(?-u)(--requirepass\s+)([^\s"'$`]\S*)"#, Some(3), Need::Any(L_REQUIREPASS)),
            g(r#"(?-u)(\bcurl\s(?:[^\n|;&]*?\s)?(?:-u|--user)\s+[^\s:]+:)([^\s"'$`]\S*)"#, Some(3), Need::Any(L_CURL)),
            // 0.9.20 (eBPF command lines): long options with the value as the next word, `openssl ... -k SECRET` /
            // `-pass pass:SECRET`, `htpasswd -b file user SECRET` (`env:`/`file:` references and `$VAR` stay readable)
            g(r#"(?-u)(--(?:pass(?:word|wd)?|token|secret|api-?key|access-token|auth-token|client-secret)\s+)([^\s"'$`\-]\S*)"#, Some(3), Need::Any(L_LONGOPT)),
            g(r#"(?-u)(\bopenssl\s(?:[^\n|;&]*?\s)?-k\s+)([^\s"'$`\-]\S*)"#, Some(3), Need::Any(L_OPENSSL)),
            // `echo SECRET | sudo -S cmd`, `echo SECRET | su`, `echo SECRET | kinit user`, `... | passwd`: the password is typed through a pipe
            g(r#"(?-u)(\b(?:echo|printf)\s+(?:-[A-Za-z]+\s+)*)('[^']+'|"[^"]+"|[^\s|;&'"]+)(\s*\|\s*(?:sudo\s+(?:-\S+\s+)*?-[A-Za-z]*S\b|su(?:\s|$)|kinit\b|smbpasswd\b|passwd\b))"#, Some(3), Need::Any(L_PIPEPW)),
            // `useradd -p HASH`, `usermod --password HASH`: the value is the encrypted (or even the plain) password of an account
            g(r#"(?-u)(\b(?:useradd|usermod)\s(?:[^\n|;&]*?\s)?(?:-p|--password)\s+)([^\s"'$`\-]\S*)"#, None, Need::Any(L_USERADD)),
            g(r#"(?-u)(\bopenssl\s(?:[^\n|;&]*?\s)?-(?:pass|passin|passout)\s+pass:)([^\s"'$`]\S*)"#, Some(3), Need::Any(L_OPENSSL)),
            g(r#"(?-u)(\bhtpasswd\s+(?:-\S+\s+)*?-[A-Za-z]*b[A-Za-z]*\s+(?:-\S+\s+)*?[^\s\-]\S*\s+\S+\s+)([^\s"'$`]\S*)"#, Some(3), Need::Any(L_HTPASSWD)),
            // Authorization header: scheme stays, token goes (variable references `$TOKEN`, `${TOKEN}` stay: not in the alphabet)
            g(r#"(?i-u)(\b(?:proxy-)?authorization\b["']?\s*[:=\s]\s*["']?(?:bearer|basic|token|digest|negotiate|apikey)\s+)([A-Za-z0-9._~+/=\-]{6,})"#, None, Need::AnyCi(L_AUTHORIZATION)),
            g(r#"(?i-u)(\bbearer\s+)([A-Za-z0-9._~+/=\-]{16,})"#, None, Need::AnyCi(L_BEARER)),
            // connection string: Server=db;User Id=sa;Password=a b c;Encrypt=true  → value up to the `;`
            g(r#"(?i-u)(\b(?:password|pwd)\s*=\s*)([^;"'\s][^;"'\r\n]*)"#, None, Need::ConnString),
            // docker config: "auth":"<base64>"
            g(r#"(?-u)("auth"\s*:\s*")([A-Za-z0-9+/=_\-]{8,})(")"#, Some(3), Need::Any(L_AUTH)),
            // token formats with a fixed prefix
            w(&format!("(?-u)(?:{tokens})"), Mode::Token, n),
            // crypt hashes (Linux shadow, htpasswd): $1$/$5$/$6$/$apr1$, bcrypt, yescrypt/scrypt
            w(r#"(?-u)\$(?:1|5|6|apr1)\$(?:rounds=[0-9]+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{20,}"#, Mode::Whole, Need::Byte(b'$')),
            w(r#"(?-u)\$2[abxy]?\$[0-9]{2}\$[./A-Za-z0-9]{50,}"#, Mode::Whole, Need::Byte(b'$')),
            w(r#"(?-u)\$(?:y|7|gy)\$[./A-Za-z0-9,]+\$[./A-Za-z0-9]+\$[./A-Za-z0-9]{40,}"#, Mode::Whole, Need::Byte(b'$')),
        ]
    })
}

/// Compiles every pattern (test/startup check: a compile error is found here, not in the field).
pub fn self_check() -> usize {
    assignment();
    hint();
    keyword_value();
    redis_user();
    ipsec_secret();
    k8s_regexes();
    for r in rules() {
        r.re.get();
    }
    rules().len()
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'+' || b == b'_' || b == b'/'
}

/// Token formats: mask whole matches, unless the neighbour byte shows that the match sits inside a longer word or
/// inside Base64 (`disk_live_…`, `…+AKIA…+…`).
fn mask_tokens(re: &Regex, line: &[u8]) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let (mut last, mut pos) = (0usize, 0usize);
    while pos < line.len() {
        let Some(m) = re.find_at(line, pos) else { break };
        let (s, e) = (m.start(), m.end());
        let url = line[s..].starts_with(b"hooks.");
        let before_ok = url || s == 0 || !is_token_byte(line[s - 1]);
        let after_ok = e >= line.len() || !line[e].is_ascii_alphanumeric() && line[e] != b'+' && line[e] != b'_';
        if before_ok && after_ok {
            out.extend_from_slice(&line[last..s]);
            out.extend_from_slice(MASK);
            last = e;
            pos = e.max(s + 1);
        } else {
            pos = s + 1;
        }
    }
    if last == 0 && out.is_empty() {
        return None;
    }
    out.extend_from_slice(&line[last..]);
    Some(out)
}

/// Fast literal pre-check for the name based rules (they are the expensive ones: unanchored, case-insensitive).
fn hint() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r#"(?i-u)pass|pwd|pw|secret|token|key"#).expect("Redaction-Regex"))
}

fn need_ok(n: Need, line: &[u8], hinted: bool) -> bool {
    match n {
        Need::Nothing => true,
        Need::Byte(b) => line.contains(&b),
        Need::ConnString => line.contains(&b';') && line.iter().filter(|c| **c == b'=').count() >= 2,
        Need::Hint => hinted,
        Need::Dsn => has_dsn_proto(line),
        Need::Define => has_ci(line, b"define("),
        Need::Any(l) => l.iter().any(|n| find_lit(line, n, false)),
        Need::AnyCi(l) => l.iter().any(|n| find_lit(line, n, true)),
    }
}

fn apply_rule(r: &Rule, l: &[u8], comment: bool, hinted: bool) -> Option<Vec<u8>> {
    if !need_ok(r.need, l, hinted) || (r.scope == Scope::NotComment && comment) || (r.scope == Scope::Comment && !comment) {
        return None;
    }
    match r.mode {
        Mode::Token => mask_tokens(r.re.get(), l),
        Mode::Whole => match r.re.get().replace_all(l, MASK) {
            Cow::Owned(v) => Some(v),
            Cow::Borrowed(_) => None,
        },
        Mode::Groups(close) => {
            match r.re.get().replace_all(l, |c: &regex::bytes::Captures| {
                let mut v = Vec::new();
                v.extend_from_slice(&c[1]);
                v.extend_from_slice(MASK);
                if let Some(m) = close.and_then(|n| c.get(n)) {
                    v.extend_from_slice(m.as_bytes());
                }
                v
            }) {
                Cow::Owned(v) => Some(v),
                Cow::Borrowed(_) => None,
            }
        }
    }
}

fn indent_of(body: &[u8]) -> usize {
    body.iter().take_while(|b| **b == b' ' || **b == b'\t').count()
}

/// `|`, `>`, `|-`, `>+2` … → YAML block scalar: the value is on the following, more indented lines
fn is_block_indicator(rest: &[u8]) -> bool {
    let t = trim(rest);
    !t.is_empty() && matches!(t[0], b'|' | b'>') && t[1..].iter().all(|c| matches!(c, b'+' | b'-' | b'0'..=b'9'))
}

/// Substring search; with `ci` ignoring ASCII case (needle in lower case). Jumps from first byte to first byte.
fn find_lit(h: &[u8], n: &[u8], ci: bool) -> bool {
    if n.is_empty() {
        return true;
    }
    let (f1, f2) = (n[0], n[0].to_ascii_uppercase());
    let mut i = 0;
    while i + n.len() <= h.len() {
        let Some(p) = h[i..=h.len() - n.len()].iter().position(|b| *b == f1 || (ci && *b == f2)) else { return false };
        let s = i + p;
        if h[s..s + n.len()].iter().zip(n).all(|(a, b)| if ci { a.to_ascii_lowercase() == *b } else { a == b }) {
            return true;
        }
        i = s + 1;
    }
    false
}

fn has_ci(h: &[u8], needle: &[u8]) -> bool {
    find_lit(h, needle, true)
}

/// `@tcp(`, `@udp(`, `@unix(`, `@pipe(`, `@memory(`, `@cloudsql(`: necessary condition of the DSN rule.
fn has_dsn_proto(l: &[u8]) -> bool {
    l.windows(5).enumerate().any(|(i, w)| {
        w[0] == b'@' && {
            let rest = &l[i + 1..];
            [&b"tcp("[..], b"udp(", b"unix(", b"pipe(", b"memory(", b"cloudsql("].iter().any(|p| rest.starts_with(p))
        }
    })
}

/// Necessary condition of the name rules (`assignment`, `keyword_value`): the line contains (any case) one of the
/// words `key`, `auth`, `pass`, `pw`, `secret`, `token`, `psk`, `credential` – every name in them contains one.
/// Only saves regex runs: a false "yes" costs time, never a result.
fn may_name_secret(l: &[u8]) -> bool {
    l.iter().enumerate().any(|(i, b)| {
        let r = &l[i..];
        let at = |w: &[u8]| r.len() >= w.len() && r.iter().zip(w).all(|(a, b)| a.to_ascii_lowercase() == *b);
        match b.to_ascii_lowercase() {
            b'k' => at(b"key"),
            b'a' => at(b"auth"),
            b'p' => at(b"pw") || at(b"pass") || at(b"psk"),
            b's' => at(b"secret"),
            b't' => at(b"token"),
            b'c' => at(b"credential"),
            _ => false,
        }
    })
}

/// Masks secrets. PEM private key blocks are replaced entirely.
/// Redaction runs on one worker thread (`redact`). Every thread that runs a regex gets its own search cache per regex (the
/// regex pool keeps up to 8 stacks, chosen by thread); with the scan pool and the other callers that multiplied the
/// caches of the ~25 patterns by the number of threads and kept them resident (a few MB). On one thread there is one set.
/// Panics are re-raised in the calling thread, so isolation (`guard::isolated`) and the abort hook behave as before.
fn on_worker<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    use std::sync::mpsc;
    type Job = Box<dyn FnOnce() + Send>;
    static W: OnceLock<Option<std::sync::Mutex<mpsc::Sender<Job>>>> = OnceLock::new();
    let w = W.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<Job>();
        std::thread::Builder::new().name("redact".into()).spawn(move || {
            for job in rx {
                job();
            }
        }).ok().map(|_| std::sync::Mutex::new(tx))
    });
    let Some(tx) = w else { return f() };
    let (rtx, rrx) = mpsc::channel();
    let job: Job = Box::new(move || {
        let _ = rtx.send(crate::guard::catching(f));
    });
    let sent = tx.lock().unwrap_or_else(|e| e.into_inner()).send(job);
    if let Err(e) = sent {
        (e.0)();
    }
    match rrx.recv() {
        Ok(Ok(v)) => v,
        Ok(Err(msg)) => panic!("{msg}"),
        Err(_) => panic!("redact worker lost"),
    }
}

pub fn redact(data: &[u8]) -> Vec<u8> {
    let d = data.to_vec();
    on_worker(move || redact_impl(&d))
}

fn redact_impl(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut in_pem = false;
    let mut in_ovpn: Option<&'static str> = None;
    // indentation of the key line of a YAML block scalar whose name is secret (`secret: |`)
    let mut block: Option<usize> = None;
    for line in data.split_inclusive(|b| *b == b'\n') {
        if let Some(tag) = in_ovpn {
            let t = trim(line);
            if t.len() == tag.len() + 3 && t.starts_with(b"</") && &t[2..t.len() - 1] == tag.as_bytes() && t.ends_with(b">") {
                in_ovpn = None;
                out.extend_from_slice(line);
            }
            continue;
        }
        if let Some(tag) = ovpn_open(line) {
            in_ovpn = Some(tag);
            out.extend_from_slice(line);
            out.extend_from_slice(MASK);
            out.push(b'\n');
            continue;
        }
        if contains(line, b"-----BEGIN") && contains(line, b"PRIVATE KEY") {
            // "-----BEGIN (RSA|EC|OPENSSH|ENCRYPTED|PGP) PRIVATE KEY( BLOCK)-----"; if the end is on the same line
            // (e.g. JSON with \n), replace only this line
            in_pem = !contains(line, b"-----END");
            out.extend_from_slice(b"-----BEGIN PRIVATE KEY (REDACTED)-----\n");
            continue;
        }
        if in_pem {
            if contains(line, b"-----END") {
                in_pem = false;
            }
            continue;
        }
        // Split off the line ending (regex works on the line without \r\n)
        let body_len = line.len() - line.iter().rev().take_while(|b| **b == b'\n' || **b == b'\r').count();
        let (body, eol) = line.split_at(body_len);
        if let Some(ind) = block {
            if trim(body).is_empty() {
                out.extend_from_slice(line);
                continue;
            }
            if indent_of(body) > ind {
                out.extend_from_slice(&body[..indent_of(body)]);
                out.extend_from_slice(MASK);
                out.extend_from_slice(eol);
                continue;
            }
            block = None;
        }
        let is_comment = body.iter().find(|b| !b.is_ascii_whitespace()).is_some_and(|b| *b == b'#' || *b == b';');
        if !is_comment {
            let name_ok = may_name_secret(body);
            // the name rules need a secret word on the line, the IPSec rule a `:` and one of its keywords (cheap literal checks)
            let ipsec_ok = body.contains(&b':') && L_IPSEC.iter().any(|n| find_lit(body, n, false));
            let found = if name_ok { assignment().captures(body).or_else(|| keyword_value().captures(body)) } else { None };
            if let Some(c) = found.or_else(|| if ipsec_ok { ipsec_secret().captures(body) } else { None }) {
                if is_block_indicator(&body[c[1].len()..]) {
                    block = Some(indent_of(body));
                }
                out.extend_from_slice(&c[1]);
                out.extend_from_slice(MASK);
                out.extend_from_slice(eol);
                continue;
            }
            if is_redis_acl(body) {
                // redis ACL (`user name on >pw`): mask passwords/hashes, permissions stay readable
                let l = redis_user().replace_all(body, |c: &regex::bytes::Captures| {
                    let mut v = c[1].to_vec();
                    v.extend_from_slice(&c[2]);
                    v.extend_from_slice(MASK);
                    v
                });
                out.extend_from_slice(&l);
                out.extend_from_slice(eol);
                continue;
            }
        }
        let mut l = body.to_vec();
        let hinted = hint().is_match(body);
        for r in rules() {
            if let Some(v) = apply_rule(r, &l, is_comment, hinted) {
                l = v;
            }
        }
        out.extend_from_slice(&l);
        out.extend_from_slice(eol);
    }
    out
}

/// Text variant for callers that work with `str` (check details, evidence lines).
pub fn redact_text(s: &str) -> String {
    String::from_utf8_lossy(&redact(s.as_bytes())).into_owned()
}

/// `user <name> on|off … >pw` (redis.conf / users.acl) – not every line starting with "user" (nginx: `user www-data;`)
fn is_redis_acl(body: &[u8]) -> bool {
    let mut t = body.split(|b| b.is_ascii_whitespace()).filter(|t| !t.is_empty());
    t.next() == Some(b"user".as_slice())
        && t.next().is_some()
        && t.any(|w| matches!(w, b"on" | b"off" | b"nopass" | b"resetpass" | b"reset") || w.starts_with(b"+") || w.starts_with(b"~"))
}

struct K8sRe {
    kind_yaml: Regex,
    kind_json: Regex,
    data_key: Regex,
    json_open: Regex,
    json_one: Regex,
    json_kv: Regex,
}

fn k8s_regexes() -> &'static K8sRe {
    static R: OnceLock<K8sRe> = OnceLock::new();
    R.get_or_init(|| {
        let c = |s: &str| Regex::new(s).expect("Redaction-Regex");
        K8sRe {
            kind_yaml: c(r#"(?-u)^kind:[ \t]*["']?Secret["']?[ \t]*(?:#.*)?$"#),
            kind_json: c(r#"(?-u)"kind"\s*:\s*"Secret""#),
            data_key: c(r#"(?-u)^[ \t]*(?:data|stringData):[ \t]*(?:#.*)?$"#),
            json_open: c(r#"(?-u)"(?:data|stringData)"\s*:\s*\{\s*$"#),
            json_one: c(r#"(?-u)("(?:data|stringData)"\s*:\s*\{)([^{}]*)(\})"#),
            json_kv: c(r#"(?-u)("(?:[^"\\]|\\.)*"\s*:\s*)"(?:[^"\\]|\\.)*""#),
        }
    })
}

/// Position of the `:` that ends a YAML key (followed by blank/end of line); quoted keys are skipped.
fn yaml_colon(body: &[u8]) -> Option<usize> {
    let mut i = indent_of(body);
    if i < body.len() && (body[i] == b'"' || body[i] == b'\'') {
        let q = body[i];
        i += 1;
        while i < body.len() && body[i] != q {
            i += 1;
        }
    }
    while i < body.len() {
        if body[i] == b':' && (i + 1 == body.len() || body[i + 1] == b' ' || body[i + 1] == b'\t') {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn json_mask_values(s: &[u8]) -> Vec<u8> {
    k8s_regexes()
        .json_kv
        .replace_all(s, |c: &regex::bytes::Captures| {
            let mut v = c[1].to_vec();
            v.extend_from_slice(b"\"");
            v.extend_from_slice(MASK);
            v.extend_from_slice(b"\"");
            v
        })
        .into_owned()
}

/// Kubernetes `Secret` (YAML documents separated by `---`, or JSON): every value below `data:`/`stringData:` is secret,
/// whatever its name (`.dockerconfigjson`, `db-conn`). ConfigMap and other kinds stay unchanged.
fn k8s_secret(data: &[u8]) -> Option<Vec<u8>> {
    if !contains(data, b"Secret") || !contains(data, b"kind") {
        return None;
    }
    let re = k8s_regexes();
    let lines: Vec<&[u8]> = data.split_inclusive(|b| *b == b'\n').collect();
    let json = data.iter().find(|b| !b.is_ascii_whitespace()).is_some_and(|b| *b == b'{');
    let mut out = Vec::with_capacity(data.len());
    let mut changed = false;
    let mut i = 0;
    while i < lines.len() {
        let mut j = i + 1;
        while j < lines.len() && (json || !is_doc_sep(lines[j])) {
            j += 1;
        }
        let doc = &lines[i..j];
        let is_secret = doc.iter().any(|l| if json { re.kind_json.is_match(l) } else { re.kind_yaml.is_match(split_eol(l).0) });
        if !is_secret {
            for l in doc {
                out.extend_from_slice(l);
            }
            i = j;
            continue;
        }
        if json {
            let mut in_data = false;
            for l in doc {
                let (body, eol) = split_eol(l);
                let mut b = body.to_vec();
                if in_data {
                    if trim(body).starts_with(b"}") {
                        in_data = false;
                    } else {
                        b = json_mask_values(body);
                    }
                } else if re.json_open.is_match(body) {
                    in_data = true;
                } else if re.json_one.is_match(body) {
                    b = re
                        .json_one
                        .replace_all(body, |c: &regex::bytes::Captures| {
                            let mut v = c[1].to_vec();
                            v.extend_from_slice(&json_mask_values(&c[2]));
                            v.extend_from_slice(&c[3]);
                            v
                        })
                        .into_owned();
                }
                changed |= b != body;
                out.extend_from_slice(&b);
                out.extend_from_slice(eol);
            }
        } else {
            let mut data_ind: Option<usize> = None;
            let mut child: Option<usize> = None;
            let mut block: Option<usize> = None;
            for l in doc {
                let (body, eol) = split_eol(l);
                let ind = indent_of(body);
                let t = trim(body);
                if let Some(di) = data_ind {
                    if t.is_empty() || t.starts_with(b"#") {
                        out.extend_from_slice(l);
                        continue;
                    }
                    if ind > di {
                        if let Some(b) = block {
                            if ind > b {
                                out.extend_from_slice(&body[..ind]);
                                out.extend_from_slice(MASK);
                                out.extend_from_slice(eol);
                                changed = true;
                                continue;
                            }
                            block = None;
                        }
                        let c = *child.get_or_insert(ind);
                        if ind > c {
                            out.extend_from_slice(&body[..ind]);
                            out.extend_from_slice(MASK);
                            out.extend_from_slice(eol);
                            changed = true;
                            continue;
                        }
                        match yaml_colon(body) {
                            Some(col) => {
                                let rest = &body[col + 1..];
                                if trim(rest).is_empty() {
                                    out.extend_from_slice(l);
                                } else {
                                    if is_block_indicator(rest) {
                                        block = Some(ind);
                                    }
                                    out.extend_from_slice(&body[..=col]);
                                    out.push(b' ');
                                    out.extend_from_slice(MASK);
                                    out.extend_from_slice(eol);
                                    changed = true;
                                }
                            }
                            None => {
                                out.extend_from_slice(&body[..ind]);
                                out.extend_from_slice(MASK);
                                out.extend_from_slice(eol);
                                changed = true;
                            }
                        }
                        continue;
                    }
                    data_ind = None;
                    child = None;
                    block = None;
                }
                if re.data_key.is_match(body) {
                    data_ind = Some(ind);
                }
                out.extend_from_slice(l);
            }
        }
        i = j;
    }
    changed.then_some(out)
}

/// Kubernetes manifests: `.yaml`, `.yml`, `.json` or a name without extension (`kubectl get -o yaml > secret`)
fn is_k8s_candidate(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.ends_with(".yaml") || n.ends_with(".yml") || n.ends_with(".json") || !n.contains('.')
}

/// Masking with knowledge of the file name: formats whose secret is at a fixed position
/// without a recognizable name before it – `chap-secrets`/`pap-secrets` (3rd column), Postfix `sasl_passwd`
/// (`host user:password`), OpenVPN `auth-user-pass` files (user, password), Kubernetes Secrets (values below `data:`).
/// Always followed by `redact`.
/// For container paths only the file name/folder is considered – the prefix does not interfere.
pub fn redact_path(path: &str, data: &[u8]) -> Vec<u8> {
    let (path, data) = (path.to_string(), data.to_vec());
    on_worker(move || redact_path_impl(&path, &data))
}

fn redact_path_impl(path: &str, data: &[u8]) -> Vec<u8> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let pre = if name == "chap-secrets" || name == "pap-secrets" || name == "srp-secrets" {
        Some(map_lines(data, |body| mask_from_field(body, 2)))
    } else if name.starts_with("sasl_passwd") && !name.ends_with(".db") && !name.ends_with(".lmdb") && !name.ends_with(".cdb") {
        Some(map_lines(data, mask_sasl))
    } else if is_ovpn_credentials(path, data) {
        let mut first = true;
        Some(map_lines(data, |body| {
            if trim(body).is_empty() || body.starts_with(b"#") {
                return None;
            }
            if std::mem::take(&mut first) {
                None
            } else {
                Some(MASK.to_vec())
            }
        }))
    } else if is_k8s_candidate(name) {
        k8s_secret(data)
    } else {
        None
    };
    match pre {
        Some(p) => redact_impl(&p),
        None => redact_impl(data),
    }
}

fn split_eol(l: &[u8]) -> (&[u8], &[u8]) {
    let n = l.len() - l.iter().rev().take_while(|b| **b == b'\n' || **b == b'\r').count();
    l.split_at(n)
}

/// YAML document separator `---` (not `-----BEGIN CERTIFICATE-----`)
fn is_doc_sep(l: &[u8]) -> bool {
    l.starts_with(b"---") && l.get(3).map_or(true, |c| c.is_ascii_whitespace())
}

/// File next to an OpenVPN configuration consisting only of user and password (`auth-user-pass file`):
/// folder `openvpn`, not a configuration (.conf/.ovpn), 2 non-empty lines without spaces
fn is_ovpn_credentials(path: &str, data: &[u8]) -> bool {
    if !path.split('/').any(|c| c == "openvpn") || path.ends_with(".conf") || path.ends_with(".ovpn") || data.len() > 4096 {
        return false;
    }
    let lines: Vec<&[u8]> = data.split(|b| *b == b'\n').map(trim).filter(|l| !l.is_empty() && !l.starts_with(b"#")).collect();
    lines.len() == 2 && lines.iter().all(|l| !l.iter().any(|b| *b == b' ' || *b == b'\t'))
}

/// Rewrite line by line (`f` returns a replacement for the line content without line ending, or None = unchanged)
fn map_lines(data: &[u8], mut f: impl FnMut(&[u8]) -> Option<Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for line in data.split_inclusive(|b| *b == b'\n') {
        let body_len = line.len() - line.iter().rev().take_while(|b| **b == b'\n' || **b == b'\r').count();
        let (body, eol) = line.split_at(body_len);
        match f(body) {
            Some(r) => out.extend_from_slice(&r),
            None => out.extend_from_slice(body),
        }
        out.extend_from_slice(eol);
    }
    out
}

/// Mask from column `n` (0-based, separated by whitespace; quotes keep a field together) to the end of the line;
/// comments and shorter lines are kept
fn mask_from_field(body: &[u8], n: usize) -> Option<Vec<u8>> {
    if trim(body).is_empty() || trim(body).starts_with(b"#") {
        return None;
    }
    let mut i = 0;
    let mut field = 0;
    while i < body.len() {
        while i < body.len() && body[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= body.len() {
            return None;
        }
        if field == n {
            let mut v = body[..i].to_vec();
            v.extend_from_slice(MASK);
            return Some(v);
        }
        if body[i] == b'"' {
            i += 1;
            while i < body.len() && body[i] != b'"' {
                i += 1;
            }
            i += 1;
        } else {
            while i < body.len() && !body[i].is_ascii_whitespace() {
                i += 1;
            }
        }
        field += 1;
    }
    None
}

/// Postfix `sasl_passwd`: `[smtp.example.com]:587 user:password` → password after the first `:` of the 2nd column
fn mask_sasl(body: &[u8]) -> Option<Vec<u8>> {
    let t = trim(body);
    if t.is_empty() || t.starts_with(b"#") {
        return None;
    }
    let start = body.iter().position(|b| !b.is_ascii_whitespace())?;
    let end_host = start + body[start..].iter().position(|b| b.is_ascii_whitespace())?;
    let cred = end_host + body[end_host..].iter().position(|b| !b.is_ascii_whitespace())?;
    let colon = cred + body[cred..].iter().position(|b| *b == b':')?;
    let mut v = body[..=colon].to_vec();
    v.extend_from_slice(MASK);
    Some(v)
}

fn contains(h: &[u8], n: &[u8]) -> bool {
    h.windows(n.len()).any(|w| w == n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(b: Vec<u8>) -> String {
        String::from_utf8_lossy(&b).into_owned()
    }

    #[test]
    fn cron_and_unit_command_lines_k0() {
        let r = s(redact(
            b"0 3 * * * root RESTIC_PASSWORD=kanarie-a restic backup\nEnvironment=BORG_PASSPHRASE=kanarie-b\n\
              1 * * * * root mysqldump -u r -pkanarie-c db\n2 * * * * root sshpass -p kanarie-d ssh h\n\
              ExecStart=/usr/bin/redis-server --requirepass kanarie-e\n3 * * * * root curl -u adm:kanarie-f http://x\n\
              4 * * * * root mysqldump -p\"$PW\" db\n5 * * * * root ssh -p 2222 h\n",
        ));
        for k in ["kanarie-a", "kanarie-b", "kanarie-c", "kanarie-d", "kanarie-e", "kanarie-f"] {
            assert!(!r.contains(k), "{k} in {r}");
        }
        assert!(r.contains("-p\"$PW\"") && r.contains("ssh -p 2222 h") && r.contains("ExecStart=/usr/bin/redis-server --requirepass"), "{r}");
    }

    #[test]
    fn command_line_secrets_as_next_word_0920() {
        let r = s(redact(
            b"app --password kanarie-g --token kanarie-h --api-key kanarie-i\nopenssl enc -aes-256-cbc -k kanarie-j -in a\n\
              openssl pkcs12 -passin pass:kanarie-k -in x\nhtpasswd -b /etc/h.pw bob kanarie-l\nhtpasswd -cb /etc/h.pw bob kanarie-m\n\
              app --password-file /x --token $TOK --passin env:PW --secret --other\n",
        ));
        for k in ["kanarie-g", "kanarie-h", "kanarie-i", "kanarie-j", "kanarie-k", "kanarie-l", "kanarie-m"] {
            assert!(!r.contains(k), "{k} in {r}");
        }
        assert!(r.contains("--password-file /x") && r.contains("--token $TOK") && r.contains("env:PW") && r.contains("--secret --other"), "{r}");
    }

    #[test]
    fn wp_config() {
        let r = s(redact(b"define( 'DB_PASSWORD', 'geheim123' );\ndefine('DB_NAME', 'wp');\n"));
        assert!(r.contains("DB_PASSWORD', '***REDACTED***'"), "{r}");
        assert!(r.contains("'wp'"));
    }
    #[test]
    fn env() {
        let r = s(redact(b"APP_KEY=base64:abc\nDB_PASSWORD=xyz\nAPP_NAME=Shop\n"));
        assert!(!r.contains("xyz"), "{r}");
        assert!(r.contains("APP_NAME=Shop"));
    }
    #[test]
    fn app_key_is_masked() {
        let r = s(redact(b"APP_KEY=base64:Zm9vYmFyYmF6cXV4\nAPP_ENV=production\nSTRIPE_SECRET_KEY = sk_live abc def\nexport AWS_SECRET_ACCESS_KEY=AKIA/xyz\n"));
        assert!(!r.contains("Zm9vYmFy"), "{r}");
        assert!(!r.contains("sk_live") && !r.contains("abc def"), "{r}");
        assert!(!r.contains("AKIA"), "{r}");
        assert!(r.contains("APP_KEY=***REDACTED***\n"), "{r}");
        assert!(r.contains("APP_ENV=production"));
    }
    #[test]
    fn wireguard_private_key_is_masked() {
        let r = s(redact(b"[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.0.0.1/24\n[Peer]\nPresharedKey = FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE=\nPublicKey = abc\n"));
        assert!(!r.contains("yAnz5TF"), "{r}");
        assert!(!r.contains("FpCyhws9"), "{r}");
        assert!(r.contains("Address = 10.0.0.1/24"));
    }
    #[test]
    fn kube_client_key_is_masked() {
        let r = s(redact(b"users:\n- name: admin\n  user:\n    client-certificate-data: LS0tQ0VSVA==\n    client-key-data: LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQ==\n    token: eyJhbGciOi.payload.sig\n"));
        assert!(!r.contains("LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQ"), "{r}");
        assert!(!r.contains("eyJhbGciOi"), "{r}");
        assert!(r.contains("- name: admin"));
    }
    #[test]
    fn passphrase_to_end_of_line() {
        let r = s(redact(b"SSL_PASSPHRASE=correct horse battery staple\nwpa_passphrase=my hidden wlan\n"));
        assert!(!r.contains("horse") && !r.contains("hidden"), "{r}");
    }
    #[test]
    fn url_creds() {
        let r = s(redact(b"DATABASE_URL=mysql://user:pass@db/x\n"));
        assert!(!r.contains(":pass@"), "{r}");
        let r = s(redact(b"$dsn = 'pgsql://app:s3cr3t@localhost/db';\n"));
        assert!(!r.contains("s3cr3t"), "{r}");
    }
    #[test]
    fn pem() {
        let r = s(redact(b"a\n-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----\nb\n"));
        assert!(!r.contains("MIIabc"));
        assert!(r.starts_with("a\n") && r.ends_with("b\n"));
        let r = s(redact(b"x\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA\n-----END OPENSSH PRIVATE KEY-----\n-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBF\n-----END PGP PRIVATE KEY BLOCK-----\ny\n"));
        assert!(!r.contains("b3BlbnNzaA") && !r.contains("lQOYBF"), "{r}");
        assert!(r.ends_with("y\n"));
        // Key on a single line (JSON): only that line, not the rest of the file
        let r = s(redact(b"{\"private_key\": \"-----BEGIN PRIVATE KEY-----\\nMIIE\\n-----END PRIVATE KEY-----\\n\",\n\"ok\": 1}\n"));
        assert!(!r.contains("MIIE") && r.contains("\"ok\": 1"), "{r}");
    }
    #[test]
    fn redis() {
        let r = s(redact_path("/etc/redis/redis.conf", b"bind 127.0.0.1\nrequirepass Sup3rGeheim\n  masterauth  Repl1ka pw\n# requirepass foobared\nport 6379\n"));
        assert!(!r.contains("Sup3rGeheim") && !r.contains("Repl1ka"), "{r}");
        assert!(r.contains("requirepass ***REDACTED***\n") && r.contains("port 6379") && r.contains("bind 127.0.0.1"), "{r}");
        let r = s(redact(b"user alice on >AlicePw #5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8 ~cache:* +get\nuser default off nopass\n"));
        assert!(!r.contains("AlicePw") && !r.contains("5e884898"), "{r}");
        assert!(r.contains("~cache:* +get") && r.contains("user default off nopass"), "{r}");
        // nginx "user" is kept
        assert_eq!(s(redact(b"user www-data;\n")), "user www-data;\n");
    }
    #[test]
    fn msmtp_and_keepalived() {
        let r = s(redact_path("/etc/msmtprc", b"account default\nhost smtp.example.com\nuser info@example.com\npassword M41lPw!\npasswordeval \"pass show mail\"\n"));
        assert!(!r.contains("M41lPw"), "{r}");
        assert!(r.contains("host smtp.example.com") && r.contains("passwordeval"), "{r}");
        let r = s(redact(b"vrrp_instance VI_1 {\n    authentication {\n        auth_type PASS\n        auth_pass k33p4l1v\n    }\n}\n"));
        assert!(!r.contains("k33p4l1v") && r.contains("auth_type PASS"), "{r}");
    }
    #[test]
    fn ipsec_secrets() {
        let r = s(redact_path("/etc/ipsec.secrets", b"# ipsec.secrets\n: PSK \"v3ryS3cret\"\nmoon.strongswan.org : RSA moonKey.pem \"KeyPass\"\n2001:db8::1 192.0.2.1 : PSK 0sFpZAZqEN6Ti9sqt4ZP5EWcqx\ncarol : EAP \"Ar3etTnp\"\ninclude /var/lib/strongswan/ipsec.secrets.inc\n"));
        for x in ["v3ryS3cret", "KeyPass", "moonKey.pem", "0sFpZAZqEN6", "Ar3etTnp"] {
            assert!(!r.contains(x), "{x}: {r}");
        }
        assert!(r.contains("moon.strongswan.org : ***REDACTED***") && r.contains("2001:db8::1 192.0.2.1 : ***REDACTED***"), "{r}");
        assert!(r.contains("include /var/lib/strongswan/ipsec.secrets.inc"), "{r}");
        // swanctl.conf: secret = …
        assert!(!s(redact(b"secrets {\n  ike-1 {\n    secret = \"0sv+NkxY9LLZvwj4qCC2o/gGrWDF2d21jL\"\n  }\n}\n")).contains("0sv+Nkx"));
    }
    #[test]
    fn ppp_secrets() {
        let data = b"# Secrets for authentication using CHAP\n# client\tserver\tsecret\t\t\tIP addresses\n\"alice\" * \"pa ss w0rd\" *\nbob\tpptpd\tB0bS3cret\t10.0.0.2\n";
        for p in ["/etc/ppp/chap-secrets", "/etc/ppp/pap-secrets", "/var/lib/machines/vpn/etc/ppp/chap-secrets"] {
            let r = s(redact_path(p, data));
            assert!(!r.contains("pa ss w0rd") && !r.contains("B0bS3cret"), "{p}: {r}");
            assert!(r.contains("\"alice\" * ***REDACTED***\n") && r.contains("bob\tpptpd\t***REDACTED***\n"), "{r}");
            assert!(r.contains("# client\tserver\tsecret"), "{r}");
        }
    }
    #[test]
    fn postfix_sasl_passwd() {
        let r = s(redact_path("/etc/postfix/sasl_passwd", b"[smtp.example.com]:587 relay@example.com:Rel4yPw:x\n# kommentar a:b\n"));
        assert!(!r.contains("Rel4yPw"), "{r}");
        assert!(r.contains("[smtp.example.com]:587 relay@example.com:***REDACTED***\n") && r.contains("# kommentar a:b"), "{r}");
    }
    #[test]
    fn ldap_and_sssd() {
        let r = s(redact_path("/etc/ldap/ldap.conf", b"BASE dc=example,dc=com\nbinddn cn=admin,dc=example,dc=com\nbindpw LdapB1nd\n"));
        assert!(!r.contains("LdapB1nd") && r.contains("binddn cn=admin"), "{r}");
        let r = s(redact_path("/etc/nslcd.conf", b"bindpw   N5lcdPw\nrootpwmodpw R00tMod\n"));
        assert!(!r.contains("N5lcdPw") && !r.contains("R00tMod"), "{r}");
        let r = s(redact_path("/etc/sssd/sssd.conf", b"[domain/x]\nldap_default_bind_dn = cn=svc\nldap_default_authtok = Sss4uth\nldap_default_authtok_type = password\n"));
        assert!(!r.contains("Sss4uth") && r.contains("ldap_default_bind_dn = cn=svc"), "{r}");
    }
    #[test]
    fn openvpn() {
        let conf = b"client\nremote vpn.example.com 1194\n<ca>\n-----BEGIN CERTIFICATE-----\nMIIca\n-----END CERTIFICATE-----\n</ca>\n<key>\nMIIkeydata\n</key>\n<tls-auth>\n-----BEGIN OpenVPN Static key V1-----\n6acef03f62675b4b1bbd03e53b187727\n-----END OpenVPN Static key V1-----\n</tls-auth>\n<tls-crypt>\nc0ffee\n</tls-crypt>\n<auth-user-pass>\nvpnuser\nVpnPassw0rd\n</auth-user-pass>\nverb 3\n";
        let r = s(redact_path("/etc/openvpn/client/office.conf", conf));
        for x in ["MIIkeydata", "6acef03f6267", "c0ffee", "VpnPassw0rd", "vpnuser"] {
            assert!(!r.contains(x), "{x}: {r}");
        }
        assert!(r.contains("MIIca") && r.contains("verb 3") && r.contains("</tls-auth>\n<tls-crypt>"), "{r}");
        // auth-user-pass file: user is kept, password masked
        let r = s(redact_path("/etc/openvpn/client/office.auth", b"vpnuser\nVpnPassw0rd\n"));
        assert_eq!(r, "vpnuser\n***REDACTED***\n");
        let r = s(redact_path("/etc/openvpn/creds.txt", b"vpnuser\r\nVpnPassw0rd\r\n"));
        assert!(!r.contains("VpnPassw0rd"), "{r}");
        // outside of openvpn/ a two-line file stays unchanged
        assert_eq!(s(redact_path("/var/www/a/b.txt", b"hello\nworld\n")), "hello\nworld\n");
    }
    #[test]
    fn code_stays_readable() {
        // normal code without secrets stays unchanged (webroot diffs)
        let code = b"<?php\n$title = 'Shop';\necho htmlspecialchars($title);\n# key: just a comment\n";
        assert_eq!(redact(code), code.to_vec());
    }
}
