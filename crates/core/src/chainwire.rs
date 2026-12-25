//! Wire format `tyrosec.chain/1` of an attack chain (field `Detection.chain`): structured nodes and edges instead of
//! English sentences, built by `chain.rs` in the agent and checked again by the ingest.
//!
//! * One contract for both sides: `normalize` rebuilds the document from known fields only (an allow-list), bounds every
//!   value, removes control and bidi characters and scrubs text values a second time. The agent runs it before sending, the
//!   ingest on arrival - an attacker who controls the monitored host controls every string in here.
//! * Versioning: `schema` is `tyrosec.chain/<major>`. Within a major version fields are only added; a receiver ignores
//!   fields it does not know. A new major version is a new schema name (the old one stays accepted for two agent minor
//!   versions).
//! * Machine-readable counterpart: `agent/proto/chain-v1.schema.json` (JSON Schema) and `chain-v1.example.json`; the
//!   tests check both against this code.
//! * Text for people is never part of the document: the central server translates `kind`, `reason` and `source` keys.

use regex::Regex;
use serde_json::{json, Map, Value};
use std::sync::OnceLock;

pub const SCHEMA: &str = "tyrosec.chain/1";
/// at most this many nodes (the last one may be a `more` node that counts the nodes left out)
pub const MAX_NODES: usize = 24;
pub const MAX_EDGES: usize = 48;
pub const MAX_GAPS: usize = 16;
/// whole document, UTF-8 bytes
pub const MAX_WIRE: usize = 16 * 1024;
/// longest text value
pub const MAX_STR: usize = 300;
pub const MAX_PROPS: usize = 16;
/// chain time span: 7 days in ms
pub const MAX_T: i64 = 7 * 86_400_000;

pub const KINDS: &[&str] = &["request", "process", "connection", "file", "login", "action", "alert", "more"];
pub const T_PREC: &[&str] = &["exact", "log", "scan", "inferred"];
pub const OUTCOMES: &[&str] = &["blocked", "succeeded", "unknown"];
pub const EDGE_TYPES: &[&str] = &["spawns", "triggers", "connects", "writes", "executes", "requests", "follows", "blocks", "authenticates"];
pub const GAP_REASONS: &[&str] = &[
    "sensor_lost",
    "no_writer_pid",
    "writer_not_in_chain",
    "no_sensor",
    "log_delay",
    "ambiguous_request",
    "file_origin_unknown",
    "parent_unknown",
    "truncated",
];
pub const SENSORS: &[&str] = &["on", "degraded", "off", "none"];

enum P {
    S(usize),
    I,
    B,
}

/// Allowed `props` keys with their type (strings: maximum length). Everything else is dropped.
fn prop_kind(k: &str) -> Option<P> {
    Some(match k {
        "method" => P::S(8),
        "path" | "exe" | "argv" | "target" => P::S(MAX_STR),
        "ip" => P::S(64),
        "proto" | "result" | "affects" => P::S(8),
        "comm" | "container" | "user" | "role" | "action" | "op" | "mode" | "phase_note" => P::S(64),
        "pid" | "ppid" | "uid" | "status" | "port" | "size" | "session_pid" | "n" | "writer_pid" => P::I,
        // 0.9.21: audit session id, login uid and terminal of an SSH session (login root of a session chain)
        "ses" | "auid" => P::I,
        "tty" => P::S(16),
        "redacted" | "partial" => P::B,
        _ => return None,
    })
}

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).expect("chainwire regex"))
}

const MASK: &str = "***REDACTED***";

/// A value after a flag, a name or a header: a quoted string (an unclosed quote runs to the end of the text: safe), or one word
const V: &str = r#"(?:"[^"]*"?|'[^']*'?|[^\s'"](?:\S*[^\s'"])?)"#;

/// Invisible characters that only serve to split a word (`--pass\u{200b}word`): they are removed, the text reads the same
fn is_zero_width(c: char) -> bool {
    matches!(c, '\u{00AD}' | '\u{034F}' | '\u{180E}' | '\u{200B}'..='\u{200D}' | '\u{2060}' | '\u{FEFF}')
}

/// Text from a hostile host -> one plain form that the patterns can match: every kind of white space (tab, new line, no-break
/// space, ideographic space ...) is one space, zero-width characters go, full-width forms become ASCII (`＝` -> `=`), control and
/// bidi characters become `?` (a file name must read like what it is, an override must not reorder the display); other control
/// characters (NUL, BEL, ESC ...) are removed.
fn clean_chars(s: &str) -> String {
    clean_chars_as(s, '?')
}

fn clean_chars_as(s: &str, bidi: char) -> String {
    s.chars()
        .filter_map(|c| {
            if is_zero_width(c) {
                None
            } else if c.is_whitespace() {
                Some(' ')
            } else if ('\u{FF01}'..='\u{FF5E}').contains(&c) {
                char::from_u32(c as u32 - 0xFEE0)
            } else if c.is_control() {
                None
            } else if matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2061}'..='\u{2064}' | '\u{2066}'..='\u{2069}') {
                Some(bidi)
            } else {
                Some(c)
            }
        })
        .collect()
}

fn cut_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// `%61ssword%3DGeheim%2199` -> `assword=Geheim!99`: printable ASCII that was written as `%XX` is written out, so that the names
/// and separators the patterns look for cannot be hidden by URL encoding (one level; `%25` stays)
fn unpercent(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let h = |c: u8| (c as char).to_digit(16);
            if let (Some(x), Some(y)) = (h(b[i + 1]), h(b[i + 2])) {
                let v = (x * 16 + y) as u8;
                if (0x21..=0x7e).contains(&v) && v != b'%' {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct Rules {
    pem: Regex,
    url: Regex,
    scp: Regex,
    flag: Regex,
    flag_non_ascii: Regex,
    short_pw: Regex,
    short_redis: Regex,
    short_ldap: Regex,
    short_arch: Regex,
    short_keygen: Regex,
    short_openssl: Regex,
    smb_user: Regex,
    rdp_pw: Regex,
    herestr: Regex,
    userpw: Regex,
    cookie_flag: Regex,
    envv: Regex,
    pw_eq: Regex,
    json: Regex,
    cookie_hdr: Regex,
    hdr: Regex,
    jwt: Regex,
    crypt: Regex,
    ident: Regex,
    pwfn: Regex,
    pw_word: Regex,
    piped: Regex,
    slack: Regex,
    hex: Regex,
    b64: Regex,
    b64_slash: Regex,
    long: Regex,
}

fn rules() -> &'static Rules {
    static R: OnceLock<Rules> = OnceLock::new();
    R.get_or_init(|| {
        let r = |p: String| Regex::new(&p).unwrap_or_else(|e| panic!("chainwire regex {p}: {e}"));
        // names that speak of a secret
        let secret_name = r"(?:pass(?:word|wd|phrase|in|out)?|pwd|secret|token|api[-_]?key|apikey|auth|credential|bearer|cookie|private[-_]?key|access[-_]?key|requirepass|masterauth)";
        Rules {
            pem: r("-----BEGIN [A-Z ]*PRIVATE KEY-----.*".into()),
            // scheme://user:password@host - the password may hold `/` and `@` (up to the last `@` of the word)
            url: r(r"(?i)([a-z][a-z0-9+.-]*://)([^\s/@:]*):(\S*)@".into()),
            // user:password@host without a scheme (scp, rsync, git)
            scp: r(r"(^|\s)([A-Za-z0-9._-]{1,32}):([^\s@/:]{3,})@([A-Za-z0-9][A-Za-z0-9.-]*)".into()),
            // --password x, --token=x, -passin pass:x, --client_secret x ... (any option whose name speaks of a secret)
            flag: r(format!(r#"(?i)((?:^|[\s'"(=])--?[a-z0-9_-]*{secret_name}[a-z0-9_-]*(?:=|\s+)){V}"#)),
            // an option name with a non-ASCII letter (a look-alike of `password`): its value goes, whatever the name says
            flag_non_ascii: r(format!(r#"((?:^|[\s'"(=])--?[A-Za-z0-9_-]*[^\x00-\x7f][^\s=]*(?:=|\s+)){V}"#)),
            // -pSECRET, -p SECRET (mysql, psql, sshpass, mongo)
            short_pw: r(format!(r"(?i)\b(mysql\w*|mariadb\w*|psql|sshpass|mongo\w*|useradd|usermod)\b([^|;&]*?\s)-p\s?{V}")),
            short_redis: r(format!(r"(?i)\b(redis-cli)\b([^|;&]*?\s)-a\s?{V}")),
            short_ldap: r(format!(r"(?i)\b(ldap\w+)\b([^|;&]*?\s)-w\s?{V}")),
            short_arch: r(format!(r"(?i)\b(7za?|zip|unzip|rar|unrar)\b([^|;&]*?\s)-(?:hp|p|P)\s?{V}")),
            // 0.9.21 review M6: ssh-keygen -N/-P passphrase, openssl -k password, smbclient -U user%password, xfreerdp /p:password
            short_keygen: r(format!(r"(?i)\b(ssh-keygen)\b([^|;&]*?\s)-[NP]\s?{V}")),
            short_openssl: r(format!(r"(?i)\b(openssl)\b([^|;&]*?\s)-k\s?{V}")),
            smb_user: r(r#"(?i)(\s-U\s?['"]?[^\s%'"]*%)[^\s'"]*"#.into()),
            rdp_pw: r(format!(r"(?i)(\s/p(?:assword)?:){V}")),
            // chpasswd <<<'root:secret' (here-string) and the like
            herestr: r(format!(r"(?i)\b((?:chpasswd|passwd|mkpasswd|openssl|base64|gpg\w*|sshpass|htpasswd|kinit|cryptsetup)\b[^|;&<]*?<<<\s*){V}")),
            // -u user:password, --user user:password (curl, wget, ...), also quoted and without a space
            userpw: r(r#"(?i)(\s(?:-u|--user|--proxy-user)(?:\s+|=|))(?:'[^':]*:[^']*'?|"[^":]*:[^"]*"?|[^\s:'"]+:\S*)"#.into()),
            cookie_flag: r(format!(r"(?i)(\s(?:-b|--cookie)(?:\s+|=)){V}")),
            // NAME=value where the name speaks of a secret (environment, query string, form data), quoted values included
            envv: r(format!(r"(?i)\b([a-z0-9_.-]*(?:pass|pwd|secret|token|api[_-]?key|private[_-]?key|credential|auth|sess(?:ion)?[_-]?id|cookie)[a-z0-9_.-]*=){V}")),
            pw_eq: r(format!(r"(?i)\b(pw=){V}")),
            // "password":"value" (JSON)
            json: r(r#"(?i)("[a-z0-9_.-]*(?:pass|pwd|secret|token|api[_-]?key|auth|credential)[a-z0-9_.-]*"\s*:\s*)(?:"[^"]*"?|[^\s,}]+)"#.into()),
            // Cookie: a=b; c=d (several pairs, up to the end of the header or of its quote)
            cookie_hdr: r(r#"(?i)((?:set-)?cookie\s*:\s*)[^'"]*"#.into()),
            // Authorization: Bearer x, X-Api-Key: x, X-Custom-Auth: x ... (any header whose name speaks of a secret)
            hdr: r(r#"(?i)\b([a-z0-9-]*(?:authorization|auth|token|api-?key|secret|session|password|credential)[a-z0-9-]*\s*:\s*)(?:bearer\s+|basic\s+|token\s+|digest\s+)?[^\s'"]+"#.into()),
            jwt: r(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*".into()),
            // crypt hashes ($6$salt$hash, $2y$10$...)
            crypt: r(r#"\$[0-9a-z]{1,2}\$[^\s'"]{6,}"#.into()),
            // CREATE USER ... IDENTIFIED BY 'x'
            ident: r(format!(r"(?i)\b(identified\s+by\s+){V}")),
            // PASSWORD('x'), password("x")
            pwfn: r(r#"(?i)\b(password\s*\(\s*)(?:'[^']*'?|"[^"]*"?)"#.into()),
            // the word after `password`, `passwd`, `passphrase` (mysqladmin password X, netrc `password X`)
            pw_word: r(format!(r"(?i)(^|[^/\w.-])((?:password|passwd|passphrase)\s+){V}")),
            // echo SECRET | base64 / chpasswd / passwd / openssl / gpg ...
            piped: r(format!(r"(?i)\b((?:echo|printf)\s+(?:-\w+\s+)*){V}(\s*\|\s*(?:base64|xxd|openssl|chpasswd|passwd|sudo\s+passwd|sudo\s+(?:-[A-Za-z]+\s+)*-[A-Za-z]*S|mkpasswd|gpg\w*|sshpass|htpasswd|kinit|cryptsetup|su|smbpasswd)\b)")),
            // Slack incoming webhook: /T.../B.../token
            slack: r(r"(/T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/)[A-Za-z0-9]{16,}".into()),
            hex: r(r"\b[0-9a-fA-F]{32,}\b".into()),
            b64: r(r"[A-Za-z0-9+=_-]{24,}".into()),
            b64_slash: r(r"[A-Za-z0-9/+=]{40,}".into()),
            long: r(r"[A-Za-z0-9+_=-]{40,}".into()),
        }
    })
}

/// a word that looks like an encoded secret: long, and upper case, lower case and digits mixed (a file name or a package name
/// rarely is)
fn looks_encoded(w: &str) -> bool {
    w.bytes().any(|b| b.is_ascii_uppercase()) && w.bytes().any(|b| b.is_ascii_lowercase()) && w.bytes().any(|b| b.is_ascii_digit())
}

/// encoded secrets by their look: hex digests (md5, sha), long mixed words (base64, keys), AWS-style 40 character secrets with `/`
fn heuristics(t: String) -> String {
    let k = rules();
    let mask_if_encoded = |c: &regex::Captures| if looks_encoded(&c[0]) { MASK.to_string() } else { c[0].to_string() };
    let mut t = k.hex.replace_all(&t, MASK).into_owned();
    t = k.b64.replace_all(&t, mask_if_encoded).into_owned();
    k.b64_slash.replace_all(&t, mask_if_encoded).into_owned()
}

/// Text from the monitored host (argv, user name, ...) -> safe to store: no control characters, secrets masked, bounded.
/// Runs in the agent before sending and again in the ingest (same function, same corpus: `testdata/chain-redact-v1.json`).
/// Wide on purpose: an over-masked word costs a little readability, a leaked password costs trust.
pub fn scrub(s: &str, max: usize) -> String {
    scrub_with(s, max, true)
}

/// Like `scrub` for a file name or program path: the same rules for secrets, but no guess from the look of a word. The random
/// file name of a web shell (`a8F3k2Zq9XwL5mP1bC7dE4g.php`) is the evidence the reader needs; only 40 characters and more go.
pub fn scrub_file(s: &str, max: usize) -> String {
    scrub_with(s, max, false)
}

fn scrub_with(s: &str, max: usize, guess: bool) -> String {
    let k = rules();
    let m = |t: String, re: &Regex, repl: &str| re.replace_all(&t, repl).into_owned();
    // bounded first: the patterns never see more than a few KB
    let mut t = unpercent(&clean_chars(&cut_chars(s, 4 * MAX_STR)));
    t = m(t, &k.pem, MASK);
    t = k
        .url
        .replace_all(&t, |c: &regex::Captures| {
            // `host:8080/path@x` is a port and a path, not a password
            let pw = &c[3];
            let port = pw.split('/').next().is_some_and(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()));
            if port && pw.contains('/') {
                c[0].to_string()
            } else {
                format!("{}{MASK}@", &c[1])
            }
        })
        .into_owned();
    t = m(t, &k.scp, &format!("${{1}}${{2}}:{MASK}@${{4}}"));
    t = m(t, &k.flag, &format!("${{1}}{MASK}"));
    t = m(t, &k.flag_non_ascii, &format!("${{1}}{MASK}"));
    t = m(t, &k.short_pw, &format!("${{1}}${{2}}-p {MASK}"));
    t = m(t, &k.short_redis, &format!("${{1}}${{2}}-a {MASK}"));
    t = m(t, &k.short_ldap, &format!("${{1}}${{2}}-w {MASK}"));
    t = m(t, &k.short_arch, &format!("${{1}}${{2}}-p {MASK}"));
    t = m(t, &k.short_keygen, &format!("${{1}}${{2}}-N {MASK}"));
    t = m(t, &k.short_openssl, &format!("${{1}}${{2}}-k {MASK}"));
    t = m(t, &k.smb_user, &format!("${{1}}{MASK}"));
    t = m(t, &k.rdp_pw, &format!("${{1}}{MASK}"));
    t = m(t, &k.herestr, &format!("${{1}}{MASK}"));
    t = m(t, &k.userpw, &format!("${{1}}{MASK}"));
    t = m(t, &k.cookie_flag, &format!("${{1}}{MASK}"));
    t = m(t, &k.envv, &format!("${{1}}{MASK}"));
    t = m(t, &k.pw_eq, &format!("${{1}}{MASK}"));
    t = m(t, &k.json, &format!("${{1}}\"{MASK}\""));
    t = m(t, &k.cookie_hdr, &format!("${{1}}{MASK}"));
    t = m(t, &k.hdr, &format!("${{1}}{MASK}"));
    t = m(t, &k.jwt, MASK);
    t = m(t, &k.crypt, MASK);
    t = m(t, &k.ident, &format!("${{1}}{MASK}"));
    t = m(t, &k.pwfn, &format!("${{1}}'{MASK}'"));
    t = m(t, &k.pw_word, &format!("${{1}}${{2}}{MASK}"));
    t = m(t, &k.piped, &format!("${{1}}{MASK}${{2}}"));
    t = m(t, &k.slack, &format!("${{1}}{MASK}"));
    // htpasswd -b FILE USER PASSWORD: the password is the last word of the command
    if t.contains("htpasswd") && t.split_whitespace().any(|w| w.starts_with('-') && !w.starts_with("--") && w.contains('b')) {
        if let Some((head, last)) = t.rsplit_once(' ') {
            if last != MASK {
                t = format!("{head} {MASK}");
            }
        }
    }
    // the general redactor (token formats of cloud services, hashes, configuration lines) word by word: it masks to the end of a
    // line when a line starts with `NAME=value`, which would swallow the rest of a command line
    t = t.split(' ').map(|w| if w.len() >= 4 { crate::redact::redact_text(w) } else { w.to_string() }).collect::<Vec<_>>().join(" ");
    if guess {
        t = heuristics(t);
    }
    t = m(t, &k.long, MASK);
    cut_chars(&t, max)
}

/// Request path without parameters, query string and fragment (they carry tokens and form data: `;jsessionid=`, `?token=`,
/// `#access_token=`), bounded
pub fn scrub_path(p: &str) -> String {
    // the same plain form first: a full-width `？` or an invisible character must not hide the cut
    // (an override character is a private marker while the cut is made: it must not look like the `?` of a query string)
    let folded = unpercent(&clean_chars_as(&cut_chars(p, 4 * MAX_STR), '\u{E000}'));
    let base = folded.split(['?', '#', ';']).next().unwrap_or("").replace('\u{E000}', "?");
    let base = base.as_str();
    let pre = scrub_with(base, MAX_STR, false);
    // a path segment that looks like an encoded secret (reset links, session ids in the path) goes - except the last one when it
    // has an extension: that is the file the request is about (a web shell with a random name must stay readable)
    let n = pre.split('/').count();
    pre.split('/')
        .enumerate()
        .map(|(i, seg)| if i + 1 == n && seg.contains('.') { seg.to_string() } else { heuristics(seg.to_string()) })
        .collect::<Vec<_>>()
        .join("/")
}

/// `0123456789ab` (12 characters of a 64-hex container id) from the text of `/proc/<pid>/cgroup`: Docker (`docker-<id>.scope`,
/// `/docker/<id>`), Podman (`libpod-<id>`, `/libpod/<id>`), containerd/CRI (`cri-containerd-<id>`, `crio-<id>`), kubepods
/// paths ending in an id. None for a process outside a container.
pub fn container_from_cgroup(text: &str) -> Option<String> {
    static ID: OnceLock<Regex> = OnceLock::new();
    let r = re(&ID, r"(?:docker[-/]|libpod[-/]|cri-containerd-|crio-|containerd[-/]|/kubepods[^\n]*?/)([0-9a-f]{64})(?:\.scope|\n|/|$)");
    for line in text.lines() {
        if let Some(c) = r.captures(line) {
            return Some(c[1][..12].to_string());
        }
    }
    None
}

fn s(v: Option<&Value>) -> Option<&str> {
    v.and_then(|x| x.as_str())
}

fn id_ok(x: &str, prefix: Option<char>) -> bool {
    match prefix {
        Some(p) => x.len() >= 2 && x.len() <= 5 && x.starts_with(p) && x[1..].bytes().all(|b| b.is_ascii_digit()),
        None => !x.is_empty() && x.len() <= 64 && x.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-')),
    }
}

fn token_ok(x: &str, max: usize) -> bool {
    !x.is_empty() && x.len() <= max && x.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'+' | b'.' | b'-'))
}

fn conf_of(v: Option<&Value>) -> Result<f64, String> {
    let c = v.and_then(|x| x.as_f64()).ok_or("conf missing")?;
    if !(0.0..=1.0).contains(&c) || c.is_nan() {
        return Err("conf out of range".into());
    }
    Ok((c * 1000.0).round() / 1000.0)
}

fn int_in(v: Option<&Value>, lo: i64, hi: i64, what: &str) -> Result<i64, String> {
    let n = v.and_then(|x| x.as_i64()).ok_or_else(|| format!("{what} missing"))?;
    if n < lo || n > hi {
        return Err(format!("{what} out of range"));
    }
    Ok(n)
}

fn norm_props(v: Option<&Value>, redact_again: bool, kind: &str) -> Result<Value, String> {
    let mut out = Map::new();
    let Some(o) = v.and_then(|x| x.as_object()) else { return Ok(Value::Object(out)) };
    for (k, val) in o {
        if out.len() >= MAX_PROPS {
            break;
        }
        match prop_kind(k) {
            None => {}
            Some(P::S(max)) => {
                if let Some(t) = val.as_str() {
                    let clean = if redact_again && kind == "request" && k == "path" {
                        // a request path never carries its query string or fragment (the agent cuts them; so does the ingest: N1)
                        scrub_path(t)
                    } else if redact_again && matches!(k.as_str(), "path" | "exe" | "target") {
                        // file names and program paths: the same secret rules, no guess from the look of a word (a web shell name stays readable)
                        scrub_file(t, max)
                    } else if redact_again {
                        scrub(t, max)
                    } else {
                        cut_chars(&clean_chars(t), max)
                    };
                    out.insert(k.clone(), Value::String(clean));
                }
            }
            Some(P::I) => {
                if let Some(n) = val.as_i64().filter(|n| (0..=4_294_967_295).contains(n)) {
                    out.insert(k.clone(), json!(n));
                }
            }
            Some(P::B) => {
                if let Some(b) = val.as_bool() {
                    out.insert(k.clone(), json!(b));
                }
            }
        }
    }
    Ok(Value::Object(out))
}

/// Check a document and rebuild it from known fields only. `Err` = reject the structure (the alert stays, without it).
/// Text values are scrubbed again (second redaction); nothing from `v` that is not on the allow-list survives.
pub fn normalize(v: &Value) -> Result<Value, String> {
    let o = v.as_object().ok_or("not an object")?;
    if s(o.get("schema")) != Some(SCHEMA) {
        return Err("unknown schema".into());
    }
    let id = s(o.get("id")).filter(|x| id_ok(x, None)).ok_or("bad id")?;
    let t0 = int_in(o.get("t0"), 1_000_000_000_000, 4_000_000_000_000, "t0")?;
    let sensor = s(o.get("sensor")).filter(|x| SENSORS.contains(x)).ok_or("bad sensor")?;
    let conf = conf_of(o.get("conf"))?;
    let score = int_in(o.get("score"), 0, 100_000, "score")?;
    let lost = int_in(o.get("lost"), 0, 1_000_000_000, "lost")?;
    let truncated = int_in(o.get("truncated"), 0, 1_000_000_000, "truncated")?;
    let nodes_in = o.get("nodes").and_then(|x| x.as_array()).ok_or("nodes missing")?;
    if nodes_in.is_empty() || nodes_in.len() > MAX_NODES {
        return Err("node count".into());
    }
    let mut nodes = Vec::new();
    let mut ids = std::collections::HashSet::new();
    for n in nodes_in {
        let no = n.as_object().ok_or("node not an object")?;
        let nid = s(no.get("id")).filter(|x| id_ok(x, Some('n'))).ok_or("bad node id")?;
        if !ids.insert(nid.to_string()) {
            return Err("duplicate node id".into());
        }
        let kind = s(no.get("kind")).filter(|x| KINDS.contains(x)).ok_or("bad kind")?;
        let t = int_in(no.get("t"), 0, MAX_T, "t")?;
        let t_prec = s(no.get("t_prec")).filter(|x| T_PREC.contains(x)).ok_or("bad t_prec")?;
        let source = s(no.get("source")).filter(|x| token_ok(x, 32)).ok_or("bad source")?;
        let outcome = s(no.get("outcome")).filter(|x| OUTCOMES.contains(x)).ok_or("bad outcome")?;
        let mut node = Map::new();
        node.insert("id".into(), json!(nid));
        node.insert("kind".into(), json!(kind));
        node.insert("t".into(), json!(t));
        node.insert("t_prec".into(), json!(t_prec));
        node.insert("source".into(), json!(source));
        node.insert("conf".into(), json!(conf_of(no.get("conf"))?));
        if let Some(p) = s(no.get("phase")) {
            if p.len() == 6 && p.starts_with("TA") && p[2..].bytes().all(|b| b.is_ascii_digit()) {
                node.insert("phase".into(), json!(p));
            }
        }
        if let Some(m) = s(no.get("mitre")) {
            let b = m.as_bytes();
            let ok = (b.len() == 5 || (b.len() == 9 && b[5] == b'.' && b[6..].iter().all(|c| c.is_ascii_digit())))
                && b[0] == b'T'
                && b[1..5].iter().all(|c| c.is_ascii_digit());
            if ok {
                node.insert("mitre".into(), json!(m));
            }
        }
        node.insert("props".into(), norm_props(no.get("props"), true, kind)?);
        node.insert("outcome".into(), json!(outcome));
        if let Some(b) = s(no.get("outcome_by")).filter(|x| token_ok(x, 32)) {
            node.insert("outcome_by".into(), json!(b));
        }
        nodes.push(Value::Object(node));
    }
    let mut edges = Vec::new();
    for e in o.get("edges").and_then(|x| x.as_array()).ok_or("edges missing")? {
        if edges.len() >= MAX_EDGES {
            return Err("edge count".into());
        }
        let eo = e.as_object().ok_or("edge not an object")?;
        let (from, to) = (s(eo.get("from")).ok_or("edge from")?, s(eo.get("to")).ok_or("edge to")?);
        if !ids.contains(from) || !ids.contains(to) || from == to {
            return Err("edge points to no node".into());
        }
        let ty = s(eo.get("type")).filter(|x| EDGE_TYPES.contains(x)).ok_or("bad edge type")?;
        let source = s(eo.get("source")).filter(|x| token_ok(x, 32)).ok_or("bad edge source")?;
        edges.push(json!({"from": from, "to": to, "type": ty, "conf": conf_of(eo.get("conf"))?, "source": source}));
    }
    let mut gaps = Vec::new();
    for g in o.get("gaps").and_then(|x| x.as_array()).ok_or("gaps missing")? {
        if gaps.len() >= MAX_GAPS {
            return Err("gap count".into());
        }
        let go = g.as_object().ok_or("gap not an object")?;
        let reason = s(go.get("reason")).filter(|x| GAP_REASONS.contains(x)).ok_or("bad gap reason")?;
        let between: Vec<&str> = go.get("between").and_then(|x| x.as_array()).ok_or("gap between")?.iter().filter_map(|x| x.as_str()).collect();
        if between.is_empty() || between.len() > 2 || between.iter().any(|b| !ids.contains(*b)) {
            return Err("gap between".into());
        }
        gaps.push(json!({"between": between, "reason": reason}));
    }
    let out = json!({
        "schema": SCHEMA, "id": id, "t0": t0, "sensor": sensor, "conf": conf, "score": score, "lost": lost, "truncated": truncated,
        "nodes": nodes, "edges": edges, "gaps": gaps,
    });
    if serde_json::to_vec(&out).map(|b| b.len()).unwrap_or(usize::MAX) > MAX_WIRE {
        return Err("too large".into());
    }
    Ok(out)
}

/// Parse text from the wire and normalize it (size limit first: nothing larger than `MAX_WIRE` is parsed)
pub fn parse(text: &str) -> Result<Value, String> {
    if text.len() > MAX_WIRE {
        return Err("too large".into());
    }
    let v: Value = serde_json::from_str(text).map_err(|e| format!("json: {e}"))?;
    // `none` (the sensors were never enabled) is a statement of the central server about a host, never of the agent (N3)
    if v.get("sensor").and_then(|x| x.as_str()) == Some("none") {
        return Err("sensor none comes from the central server only".into());
    }
    normalize(&v)
}

/// Retention step: what identifies a person or can carry a secret leaves the stored document, the structure stays
/// (IP, user, argv, path, target, session). The result is marked (`redacted: true` on the document).
pub fn redact_stored(v: &mut Value) {
    const DROP: &[&str] = &["ip", "user", "argv", "path", "target", "session_pid", "writer_pid"];
    if let Some(nodes) = v.get_mut("nodes").and_then(|n| n.as_array_mut()) {
        for n in nodes {
            if let Some(p) = n.get_mut("props").and_then(|p| p.as_object_mut()) {
                for k in DROP {
                    p.remove(*k);
                }
                p.insert("redacted".into(), json!(true));
            }
        }
    }
    if let Some(o) = v.as_object_mut() {
        o.insert("redacted".into(), json!(true));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// the shared test corpus (agent and ingest run the same file; the PHP side of the central server reads it as well)
    pub const CORPUS: &str = include_str!("../testdata/chain-redact-v1.json");

    #[test]
    fn corpus_is_scrubbed() {
        let cases: Vec<Value> = serde_json::from_str(CORPUS).unwrap();
        assert!(cases.len() >= 30, "corpus too small: {}", cases.len());
        for c in cases {
            let name = c["name"].as_str().unwrap();
            let out = scrub(c["in"].as_str().unwrap(), MAX_STR);
            for bad in c["must_not_contain"].as_array().unwrap() {
                assert!(!out.contains(bad.as_str().unwrap()), "{name}: `{bad}` survived in `{out}`");
            }
            for good in c["must_contain"].as_array().into_iter().flatten() {
                assert!(out.contains(good.as_str().unwrap()), "{name}: `{good}` missing in `{out}`");
            }
            assert!(out.chars().all(|ch| !ch.is_control()), "{name}: control character in output");
            assert!(out.chars().count() <= MAX_STR, "{name}: too long");
            // idempotent: a second pass (ingest after agent) never un-masks and never mangles further
            assert_eq!(scrub(&out, MAX_STR), out, "{name}: not stable");
        }
    }

    #[test]
    fn query_strings_and_control_characters_go() {
        assert_eq!(scrub_path("/a/b.php?token=abc#x"), "/a/b.php");
        // white space is one space, an override stays visible as `?`, other control characters are gone
        assert_eq!(scrub("a\nb\u{202e}c\0d", 100), "a b?cd");
    }

    #[test]
    fn container_ids() {
        let id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(container_from_cgroup(&format!("0::/system.slice/docker-{id}.scope\n")).as_deref(), Some("0123456789ab"));
        assert_eq!(container_from_cgroup(&format!("12:cpu:/docker/{id}\n")).as_deref(), Some("0123456789ab"));
        assert_eq!(container_from_cgroup(&format!("0::/machine.slice/libpod-{id}.scope/container\n")).as_deref(), Some("0123456789ab"));
        assert_eq!(container_from_cgroup("0::/user.slice/user-1000.slice/session-3.scope\n"), None);
        assert_eq!(container_from_cgroup("0::/system.slice/php8.2-fpm.service\n"), None);
    }

    fn doc() -> Value {
        json!({
            "schema": SCHEMA, "id": "c-1", "t0": 1_766_138_401_000i64, "sensor": "on", "conf": 1.0, "score": 9, "lost": 0, "truncated": 0,
            "nodes": [
                {"id": "n1", "kind": "request", "t": 0, "t_prec": "log", "source": "weblog", "conf": 1.0, "phase": "TA0001", "mitre": "T1190",
                 "props": {"method": "POST", "path": "/up/x.php", "status": 200, "ip": "203.0.113.9"}, "outcome": "succeeded", "outcome_by": "http_status"},
                {"id": "n2", "kind": "process", "t": 600, "t_prec": "exact", "source": "ebpf_exec", "conf": 0.98, "props": {"pid": 5001, "argv": "-c id"}, "outcome": "succeeded"}
            ],
            "edges": [{"from": "n1", "to": "n2", "type": "triggers", "conf": 0.9, "source": "timing"}],
            "gaps": [{"between": ["n1", "n2"], "reason": "log_delay"}]
        })
    }

    #[test]
    fn normalize_accepts_and_rebuilds() {
        let mut d = doc();
        d["evil"] = json!("<script>");
        d["nodes"][0]["props"]["injected"] = json!("x");
        d["nodes"][0]["props"]["path"] = json!("/up/\u{202e}x.php");
        let n = normalize(&d).unwrap();
        assert!(n.get("evil").is_none());
        assert!(n["nodes"][0]["props"].get("injected").is_none());
        assert_eq!(n["nodes"][0]["props"]["path"], "/up/?x.php");
    }

    #[test]
    fn normalize_rejects_bad_structure() {
        for f in [
            |d: &mut Value| d["schema"] = json!("tyrosec.chain/2"),
            |d: &mut Value| d["nodes"][0]["kind"] = json!("wizard"),
            |d: &mut Value| d["nodes"][0]["outcome"] = json!("maybe"),
            |d: &mut Value| d["nodes"][1]["id"] = json!("n1"),
            |d: &mut Value| d["edges"][0]["to"] = json!("n9"),
            |d: &mut Value| d["edges"][0]["type"] = json!("loves"),
            |d: &mut Value| d["edges"][0]["conf"] = json!(1.5),
            |d: &mut Value| d["gaps"][0]["reason"] = json!("because"),
            |d: &mut Value| d["t0"] = json!(5),
            |d: &mut Value| d["id"] = json!("a b"),
            |d: &mut Value| d["nodes"] = json!([]),
            |d: &mut Value| d["sensor"] = json!("maybe"),
        ] {
            let mut d = doc();
            f(&mut d);
            assert!(normalize(&d).is_err(), "{d}");
        }
        // size: 3000 nodes are refused before anything is built
        assert!(parse(&"x".repeat(MAX_WIRE + 1)).is_err());
        assert!(parse("{").is_err());
    }

    #[test]
    fn stored_redaction_keeps_structure() {
        let mut n = normalize(&doc()).unwrap();
        redact_stored(&mut n);
        assert!(n["nodes"][0]["props"].get("ip").is_none() && n["nodes"][0]["props"].get("path").is_none());
        assert_eq!(n["nodes"][0]["props"]["method"], "POST");
        assert_eq!(n["redacted"], true);
        assert_eq!(n["edges"].as_array().unwrap().len(), 1);
    }
}

/// Test support: the part of JSON Schema that `chain-v1.schema.json` uses (type, const, enum, required, properties,
/// additionalProperties, items, min/maxItems, min/maxLength, pattern, minimum/maximum, $ref into `$defs`). The contract
/// tests run the documents of the agent and the examples through it, so schema and code cannot drift apart.
#[cfg(test)]
pub(crate) mod testkit {
    use serde_json::Value;

    pub const SCHEMA_TEXT: &str = include_str!("../../../proto/chain-v1.schema.json");
    pub const EXAMPLE_TEXT: &str = include_str!("../../../proto/chain-v1.example.json");

    pub fn check(schema: &Value, v: &Value, root: &Value, at: &str) -> Result<(), String> {
        if let Some(r) = schema.get("$ref").and_then(|r| r.as_str()) {
            let name = r.strip_prefix("#/$defs/").ok_or("only #/$defs refs")?;
            return check(&root["$defs"][name], v, root, at);
        }
        if let Some(c) = schema.get("const") {
            if c != v {
                return Err(format!("{at}: const"));
            }
        }
        if let Some(e) = schema.get("enum").and_then(|e| e.as_array()) {
            if !e.contains(v) {
                return Err(format!("{at}: {v} not in enum"));
            }
        }
        if let Some(t) = schema.get("type").and_then(|t| t.as_str()) {
            let ok = match t {
                "object" => v.is_object(),
                "array" => v.is_array(),
                "string" => v.is_string(),
                "integer" => v.is_i64() || v.is_u64(),
                "number" => v.is_number(),
                "boolean" => v.is_boolean(),
                _ => return Err(format!("{at}: unknown type {t}")),
            };
            if !ok {
                return Err(format!("{at}: not a {t}"));
            }
        }
        if let (Some(n), Some(min)) = (v.as_f64(), schema.get("minimum").and_then(|m| m.as_f64())) {
            if n < min {
                return Err(format!("{at}: below minimum"));
            }
        }
        if let (Some(n), Some(max)) = (v.as_f64(), schema.get("maximum").and_then(|m| m.as_f64())) {
            if n > max {
                return Err(format!("{at}: above maximum"));
            }
        }
        if let Some(s) = v.as_str() {
            if let Some(max) = schema.get("maxLength").and_then(|m| m.as_u64()) {
                if s.chars().count() as u64 > max {
                    return Err(format!("{at}: too long"));
                }
            }
            if let Some(p) = schema.get("pattern").and_then(|p| p.as_str()) {
                if !regex::Regex::new(p).map_err(|e| e.to_string())?.is_match(s) {
                    return Err(format!("{at}: `{s}` does not match {p}"));
                }
            }
        }
        if let Some(a) = v.as_array() {
            if let Some(max) = schema.get("maxItems").and_then(|m| m.as_u64()) {
                if a.len() as u64 > max {
                    return Err(format!("{at}: too many items"));
                }
            }
            if let Some(min) = schema.get("minItems").and_then(|m| m.as_u64()) {
                if (a.len() as u64) < min {
                    return Err(format!("{at}: too few items"));
                }
            }
            if let Some(it) = schema.get("items") {
                for (i, x) in a.iter().enumerate() {
                    check(it, x, root, &format!("{at}[{i}]"))?;
                }
            }
        }
        if let (Some(o), Some(max)) = (v.as_object(), schema.get("maxProperties").and_then(|m| m.as_u64())) {
            if o.len() as u64 > max {
                return Err(format!("{at}: too many properties"));
            }
        }
        if let Some(o) = v.as_object() {
            for r in schema.get("required").and_then(|r| r.as_array()).into_iter().flatten() {
                let k = r.as_str().unwrap_or("");
                if !o.contains_key(k) {
                    return Err(format!("{at}: missing `{k}`"));
                }
            }
            let props = schema.get("properties").and_then(|p| p.as_object());
            for (k, x) in o {
                match props.and_then(|p| p.get(k)) {
                    Some(sub) => check(sub, x, root, &format!("{at}.{k}"))?,
                    None => {
                        if schema.get("additionalProperties") == Some(&Value::Bool(false)) {
                            return Err(format!("{at}: unexpected `{k}`"));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub fn validate(doc: &Value) -> Result<(), String> {
        let schema: Value = serde_json::from_str(SCHEMA_TEXT).map_err(|e| e.to_string())?;
        check(&schema, doc, &schema, "$")
    }
}

#[cfg(test)]
mod contract_tests {
    use super::*;

    #[test]
    fn the_example_follows_the_schema_and_the_code() {
        let ex: Value = serde_json::from_str(testkit::EXAMPLE_TEXT).unwrap();
        testkit::validate(&ex).unwrap();
        // the code accepts it and rebuilds the same document
        let n = normalize(&ex).unwrap();
        testkit::validate(&n).unwrap();
        assert_eq!(n["nodes"].as_array().unwrap().len(), 6);
        assert!(serde_json::to_vec(&ex).unwrap().len() < MAX_WIRE);
    }

    #[test]
    fn the_schema_rejects_what_the_code_rejects() {
        let ex: Value = serde_json::from_str(testkit::EXAMPLE_TEXT).unwrap();
        let bad: Vec<Box<dyn Fn(&mut Value)>> = vec![
            Box::new(|d| d["schema"] = json!("tyrosec.chain/2")),
            Box::new(|d| d["nodes"][0]["kind"] = json!("wizard")),
            Box::new(|d| d["nodes"][0]["outcome"] = json!("maybe")),
            Box::new(|d| d["nodes"][0]["props"]["secret"] = json!("x")),
            Box::new(|d| d["nodes"][0]["props"]["pid"] = json!(-1)),
            Box::new(|d| d["edges"][0]["type"] = json!("loves")),
            Box::new(|d| d["edges"][0]["conf"] = json!(2)),
            Box::new(|d| d["gaps"][0]["reason"] = json!("because")),
            Box::new(|d| d["t0"] = json!(5)),
            Box::new(|d| d["nodes"][0]["id"] = json!("x1")),
            Box::new(|d| d["nodes"][0]["mitre"] = json!("T12")),
            Box::new(|d| d["nodes"][0]["props"]["argv"] = json!("a".repeat(301))),
            Box::new(|d| {
                d.as_object_mut().unwrap().remove("gaps");
            }),
        ];
        for f in bad {
            let mut d = ex.clone();
            f(&mut d);
            assert!(testkit::validate(&d).is_err(), "schema accepted {d}");
        }
    }
}

#[cfg(test)]
mod real_data_tests {
    use super::*;

    const REAL: [(&str, &str); 3] = [
        ("full", include_str!("../testdata/chain-real-1-full.json")),
        ("minimal-upload", include_str!("../testdata/chain-real-2-minimal-upload.json")),
        ("minimal-download", include_str!("../testdata/chain-real-3-minimal-download.json")),
    ];

    /// Chains that the agent produced in the lab (nginx + php-fpm, web shell, reverse shell, download; documents as stored by
    /// the ingest, addresses from RFC 5737 only): contract regression - schema, code check, and the check is stable
    #[test]
    fn real_lab_chains_follow_the_contract() {
        for (name, text) in REAL {
            let v: Value = serde_json::from_str(text).unwrap();
            testkit::validate(&v).unwrap_or_else(|e| panic!("{name}: {e}"));
            let n = normalize(&v).unwrap_or_else(|e| panic!("{name}: {e}"));
            // the check keeps every node, edge and gap of a document of the agent (numbers: 1 and 1.0 are the same here), and is stable
            for k in ["nodes", "edges", "gaps"] {
                assert_eq!(n[k].as_array().unwrap().len(), v[k].as_array().unwrap().len(), "{name}: {k}");
            }
            assert_eq!(normalize(&n).unwrap(), n, "{name}: stable");
            assert!(text.len() < MAX_WIRE, "{name}");
            // no address outside the documentation ranges
            for ip in regex::Regex::new(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b").unwrap().find_iter(text) {
                assert!(ip.as_str().starts_with("203.0.113.") || ip.as_str().starts_with("198.51.100.") || ip.as_str().starts_with("192.0.2."), "{name}: {}", ip.as_str());
            }
        }
    }
}
