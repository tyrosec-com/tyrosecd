//! Redaction at the host (stage T1, privacy rule): nothing that leaves the helper contains what a visitor wrote.
//!
//! Two layers. `hit_snippet` (used for findings) is a positive list: of the text around a match only punctuation, URL
//! escapes and words of an attack vocabulary survive, every other word, number and name is replaced by `*`. `scrub` is the
//! older key-based filter (passwords, tokens, cookies, e-mail addresses, long numbers) and still covers host and path.
//! The clear text itself never leaves the helper's memory.

use regex::Regex;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

pub const SNIPPET_MAX: usize = 120;

fn re_secret_kv() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        // key=value, key: value, "key":"value", key%3Dvalue
        Regex::new(
            r#"(?i)((?:pass(?:word|wd|phrase)?|pwd|pw|secret|token|api[_-]?key|apikey|access[_-]?key|auth(?:orization)?|bearer|session(?:id)?|sess|sid|cookie|csrf|xsrf|nonce|signature|credential|private[_-]?key|card|cvv|cvc|iban|ssn)[a-z0-9_\-]{0,20}["']?\s*(?:=|:|%3d|%3a)\s*["']?)[^&"'<>
]{1,200}"#,
        )
        .unwrap()
    })
}
fn re_auth() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)\b(bearer|basic|digest|negotiate)\s+[A-Za-z0-9._~+/=\-]{6,}").unwrap())
}
fn re_mail() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"[A-Za-z0-9._%+\-]{1,64}(?:@|%40)[A-Za-z0-9.\-]{1,255}\.[A-Za-z]{2,24}").unwrap())
}
fn re_digits() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    // 12 or more digits, also split by blanks or dashes (card and account numbers)
    R.get_or_init(|| Regex::new(r"\d(?:[ \-]?\d){11,}").unwrap())
}
fn re_token() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"[A-Za-z0-9+/_\-=]{32,}").unwrap())
}

/// Replace secrets in `s`
pub fn scrub(s: &str) -> String {
    let a0 = re_auth().replace_all(s, "${1} ***");
    let a = re_secret_kv().replace_all(&a0, "${1}***");
    let b = a;
    let c = re_mail().replace_all(&b, "[mail]");
    let d = re_digits().replace_all(&c, "[num]");
    let e = re_token().replace_all(&d, "[tok]");
    e.into_owned()
}

/// Snippet of a hit: the text is cut first (on a character border, a little longer than the result because redaction
/// shortens), then redacted, then cut to `SNIPPET_MAX` bytes; control characters become dots.
pub fn snippet(text: &str) -> String {
    let mut cut = text.len().min(SNIPPET_MAX * 3);
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    let red = scrub(&text[..cut]);
    let mut out = String::with_capacity(SNIPPET_MAX + 3);
    for ch in red.chars() {
        let c = if ch.is_control() { '.' } else { ch };
        if out.len() + c.len_utf8() > SNIPPET_MAX {
            out.push_str("...");
            return out;
        }
        out.push(c);
    }
    if cut < text.len() {
        out.push_str("...");
    }
    out
}

/// Overwrite bytes with zeros in a way the compiler may not drop (clear text of visitors must not linger in freed memory)
pub fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        // SAFETY: a plain write to a valid byte
        unsafe { std::ptr::write_volatile(x, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// the whole allocation of a vector (its capacity, not only the used part), then empty
pub fn wipe_vec(v: &mut Vec<u8>) {
    let cap = v.capacity();
    let p = v.as_mut_ptr();
    // SAFETY: `p` points to `cap` bytes owned by the vector; the bytes beyond `len` may be uninitialised, writing zeros
    // to them is fine for `u8`
    for i in 0..cap {
        unsafe { std::ptr::write_volatile(p.add(i), 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    v.clear();
}

pub fn wipe_string(s: &mut String) {
    // SAFETY: zero bytes are valid UTF-8
    unsafe { wipe(s.as_bytes_mut()) };
    s.clear();
}

/// words of an attack vocabulary that may stay in an excerpt (lower case); everything else is a visitor's text
const KEEP: &[&str] = &[
    // SQL
    "select", "union", "all", "from", "where", "and", "or", "not", "null", "insert", "into", "update", "set", "delete", "drop", "table", "values",
    "order", "by", "group", "having", "limit", "offset", "sleep", "benchmark", "waitfor", "delay", "concat", "char", "chr", "cast", "convert", "like",
    "information_schema", "schema", "columns", "database", "version", "load_file", "outfile", "dumpfile", "extractvalue", "updatexml", "exec", "xp_cmdshell",
    "case", "when", "then", "else", "end", "if", "ascii", "substring", "substr", "mid", "count", "sysdate", "pg_sleep", "rlike", "regexp", "between", "exists",
    // HTML, script
    "script", "alert", "onerror", "onload", "onclick", "onmouseover", "onfocus", "img", "src", "svg", "iframe", "javascript", "vbscript", "document",
    "cookie", "eval", "prompt", "confirm", "console", "fetch", "body", "href", "style", "expression", "atob", "fromcharcode", "window", "location", "object", "embed",
    // code, shell, files
    "php", "system", "shell_exec", "passthru", "popen", "proc_open", "base64_decode", "assert", "bash", "sh", "curl", "wget", "nc", "cmd", "whoami",
    "uname", "cat", "etc", "passwd", "shadow", "bin", "tmp", "dev", "null", "proc", "self", "environ", "win", "ini", "windows", "boot", "usr", "var", "log", "www",
    "powershell", "chmod", "python", "perl", "ruby", "echo", "ls", "ping", "sleep", "env", "printenv", "cgi", "exe", "dll", "jsp", "asp", "aspx",
    // Log4Shell, SSRF, XML, templates
    "jndi", "ldap", "ldaps", "rmi", "dns", "iiop", "http", "https", "ftp", "gopher", "file", "lower", "upper", "java", "sys", "env", "doctype", "entity", "system", "public",
    "localhost", "internal", "metadata", "class", "getruntime", "runtime", "processbuilder", "freemarker", "spel", "ognl",
    // common markers
    "xss", "sqli", "rce",
];

fn keep_word(w: &str) -> bool {
    let l = w.to_ascii_lowercase();
    // a single digit is attack syntax (`1=1`, `0`, `1,2,3`); longer numbers are somebody's number. Runs of numbers are handled by the caller
    if w.len() == 1 && w.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    KEEP.contains(&l.as_str())
}

/// names of fields whose value is personal or secret: the value after `name=`, `name:`, `"name":"` is masked even when it is a word of
/// the attack vocabulary (`pw=admin`, `password='test'`)
const SENSITIVE: &[&str] = &[
    "pass", "pwd", "pw", "secret", "token", "key", "auth", "sess", "sid", "cred", "user", "login", "name", "mail", "phone", "tel", "mobile", "pin", "otp", "card",
    "cvv", "cvc", "iban", "account", "ssn", "code", "reset", "addr", "street", "city", "zip", "birth", "nonce", "csrf", "sign",
];

fn sensitive(w: &str) -> bool {
    let l = w.to_ascii_lowercase();
    SENSITIVE.iter().any(|s| l.contains(s))
}

#[derive(Debug, Clone)]
enum Tk {
    /// a word (letters, digits, `_`); `mask` is set when it must not stay whatever the vocabulary says
    W { text: String, mask: bool },
    /// anything else: punctuation, a `%xx` escape, a control character (already turned into a dot)
    P(String),
}

/// Excerpt of a match for a finding (positive list): punctuation, URL escapes (`%27`) and attack words stay, every other
/// word or number becomes `*`, control characters become dots; at most `HIT_MAX` bytes. A name, a street, a phone number,
/// a PIN, a password or a free text around the match cannot get into the result. Stricter than the word list alone
/// (review F5): numbers of two or more digits and runs of numbers (`01 23 45 67 89`, `12/05/85`) are masked, and the value behind a
/// field with a personal or secret name (`pw=admin`, `password='test'`) is masked even if it is a word of the vocabulary.
pub const HIT_MAX: usize = 96;

pub fn hit_snippet(text: &str) -> String {
    // tokens of the first characters only: the result is at most HIT_MAX bytes long
    let chars: Vec<char> = text.chars().take(HIT_MAX * 8).collect();
    let more = text.chars().nth(HIT_MAX * 8).is_some();
    let mut toks: Vec<Tk> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '%' && i + 2 < chars.len() && chars[i + 1].is_ascii_hexdigit() && chars[i + 2].is_ascii_hexdigit() {
            toks.push(Tk::P(chars[i..i + 3].iter().collect()));
            i += 3;
        } else if c.is_alphanumeric() || c == '_' {
            let mut j = i;
            while j < chars.len() && (chars[j].is_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            toks.push(Tk::W { text: chars[i..j].iter().collect(), mask: false });
            i = j;
        } else {
            toks.push(Tk::P(if c.is_control() { '.' } else { c }.to_string()));
            i += 1;
        }
    }
    // 1. the value behind a field with a personal or secret name
    for k in 0..toks.len() {
        let Tk::W { text, .. } = &toks[k] else { continue };
        if !sensitive(text) {
            continue;
        }
        let (mut assigned, mut m) = (false, k + 1);
        while m < toks.len() {
            match &toks[m] {
                Tk::P(p) if p == "=" || p == ":" || p.eq_ignore_ascii_case("%3d") || p.eq_ignore_ascii_case("%3a") => assigned = true,
                Tk::P(p) if p == " " || p == "\t" || p == "\"" || p == "'" || p == "`" || p == "%22" || p == "%27" || p == "%20" => {}
                Tk::W { .. } => break,
                _ => {
                    assigned = false;
                    break;
                }
            }
            m += 1;
        }
        if assigned {
            if let Some(Tk::W { mask, .. }) = toks.get_mut(m) {
                *mask = true;
            }
        }
    }
    // 2. runs of numbers joined by blanks, dashes, dots, slashes or colons (phone numbers, dates, card numbers split in groups)
    let is_num = |t: &Tk| matches!(t, Tk::W { text, .. } if text.bytes().all(|b| b.is_ascii_digit()));
    let joiner = |t: &Tk| matches!(t, Tk::P(p) if p.len() == 1 && b" -./:".contains(&p.as_bytes()[0]));
    let mut k = 0;
    while k < toks.len() {
        if !is_num(&toks[k]) {
            k += 1;
            continue;
        }
        let mut end = k + 1;
        while end + 1 < toks.len() && joiner(&toks[end]) && is_num(&toks[end + 1]) {
            end += 2;
        }
        let digits: usize = toks[k..end].iter().map(|t| if let Tk::W { text, .. } = t { text.len() } else { 0 }).sum();
        if end - k >= 2 && digits >= 4 {
            for t in &mut toks[k..end] {
                if let Tk::W { mask, .. } = t {
                    *mask = true;
                }
            }
        }
        k = end;
    }
    let mut out = String::new();
    let mut idx = 0;
    while idx < toks.len() && out.len() < HIT_MAX {
        match &toks[idx] {
            Tk::W { text, mask } => out.push_str(if !*mask && keep_word(text) { text } else { "*" }),
            Tk::P(p) => out.push_str(p),
        }
        idx += 1;
    }
    if idx < toks.len() || more {
        out.push_str("...");
    }
    // a run of stars says nothing more than one
    let mut o2 = String::with_capacity(out.len());
    let mut prev_star = false;
    for ch in out.chars() {
        if ch == '*' && prev_star {
            continue;
        }
        prev_star = ch == '*';
        o2.push(ch);
    }
    o2
}

/// Name of a target (JSON path, header name, multipart field) for a finding: field names are chosen by the visitor too, so
/// only identifier characters stay, the rest becomes `_`, long runs of digits and token-like strings are replaced.
pub fn label(t: &str) -> String {
    let seg_ok = |s: &str| s == "<key>" || (!s.is_empty() && s.len() <= 32 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'));
    let mut out = String::new();
    let mut seg = String::new();
    let flush = |seg: &mut String, out: &mut String| {
        if !seg.is_empty() {
            out.push_str(if seg_ok(seg) { seg } else { "*" });
            seg.clear();
        }
    };
    for c in t.chars().take(160) {
        if c == '.' || c == ':' {
            flush(&mut seg, &mut out);
            out.push(c);
        } else {
            seg.push(c);
        }
    }
    flush(&mut seg, &mut out);
    scrub(&out)
}

/// Salted hash of a whole request (never reversible without the clear text; the salt lives only in the helper's memory)
pub struct Hasher {
    salt: [u8; 16],
}

impl Hasher {
    pub fn new() -> Self {
        let mut salt = [0u8; 16];
        let ok = std::fs::File::open("/dev/urandom").and_then(|mut f| std::io::Read::read_exact(&mut f, &mut salt)).is_ok();
        if !ok {
            // no random source: time and pid (the hash is a correlation aid, not a secret)
            let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(1);
            salt[..8].copy_from_slice(&(t as u64).to_le_bytes());
            salt[8..12].copy_from_slice(&std::process::id().to_le_bytes());
        }
        Hasher { salt }
    }
    pub fn hash(&self, parts: &[&[u8]]) -> String {
        let mut h = Sha256::new();
        h.update(self.salt);
        for p in parts {
            h.update((p.len() as u64).to_le_bytes());
            h.update(p);
        }
        let d = h.finalize();
        d[..8].iter().map(|b| format!("{b:02x}")).collect()
    }
}

impl Default for Hasher {
    fn default() -> Self {
        Self::new()
    }
}

/// A path segment that can carry a secret or an identity (`/reset/<token>`, `/user/4711/orders`, `/invite/a1b2c3d4e5`): long, with
/// several digits, or letters mixed with digits. Such a segment is replaced by `*`; ordinary names (`index.php`, `wp-login.php`) stay.
fn segment_is_opaque(seg: &str) -> bool {
    let digits = seg.chars().filter(|c| c.is_ascii_digit()).count();
    let letters = seg.chars().filter(|c| c.is_ascii_alphabetic()).count();
    seg.chars().count() >= 16 || digits >= 4 || (seg.chars().count() >= 8 && digits >= 1 && letters >= 1) || (seg.contains('%') && seg.chars().count() >= 12)
}

fn path_part(p: &str) -> String {
    let p: String = p.chars().take(200).collect();
    let segs: Vec<String> = p.split('/').map(|s| if segment_is_opaque(s) { "*".to_string() } else { s.to_string() }).collect();
    scrub(&segs.join("/"))
}

/// Path without query values: `/a/b?x=&y=` (keys stay, values go) - values may carry secrets
pub fn path_without_values(target: &str) -> String {
    let (p, q) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    let mut out = path_part(p);
    if let Some(q) = q {
        out.push('?');
        let keys: Vec<String> = q.split('&').take(20).map(|kv| kv.split('=').next().unwrap_or("").chars().take(40).collect::<String>()).collect();
        out.push_str(&keys.iter().map(|k| format!("{}=", scrub(k))).collect::<Vec<_>>().join("&"));
    }
    out.chars().map(|c| if c.is_control() { '.' } else { c }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_replaced() {
        for (inp, must_not) in [
            ("user=bob&password=hunter2xyz&x=1", "hunter2xyz"),
            ("{\"password\":\"s3cr3t-value\"}", "s3cr3t-value"),
            ("Authorization: Bearer abcdefghijklmnop123456", "abcdefghijklmnop123456"),
            ("Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA"),
            ("card=4111 1111 1111 1111", "4111"),
            ("n=4111111111111111", "4111111111111111"),
            ("mail=max.muster@example.org", "max.muster"),
            ("mail=max.muster%40example.org", "max.muster"),
            ("sid=abcdef012345", "abcdef012345"),
            ("x=ghp_fakefakefakefakefakefakefakefakefakefake", "fakefakefakefakefakefa"), // guard:ok
            ("api_key=AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"), // guard:ok
            ("pw%3Dsecret123", "secret123"),
        ] {
            let o = scrub(inp);
            assert!(!o.contains(must_not), "{inp} -> {o}");
        }
    }

    #[test]
    fn attack_text_survives() {
        let o = snippet("id=1 union select 1,2,3-- -");
        assert!(o.contains("union select"), "{o}");
        let o = snippet("<script>alert(1)</script>");
        assert!(o.contains("<script>"), "{o}");
    }

    #[test]
    fn snippet_is_bounded_and_clean() {
        let long = "a".repeat(5000);
        assert!(snippet(&long).len() <= SNIPPET_MAX + 3);
        let o = snippet("a\u{0}b\r\nc\u{7f}d");
        assert!(!o.chars().any(|c| c.is_control()), "{o:?}");
        let multi = "\u{00e4}".repeat(500);
        assert!(snippet(&multi).len() <= SNIPPET_MAX + 3);
    }

    #[test]
    fn path_keeps_keys_not_values() {
        assert_eq!(path_without_values("/login?user=bob&pass=x"), "/login?user=&pass=");
        assert_eq!(path_without_values("/a"), "/a");
    }

    #[test]
    fn wipe_zeroes_the_whole_allocation() {
        let mut v = Vec::with_capacity(64);
        v.extend_from_slice(b"password=hunter2");
        let p = v.as_ptr();
        wipe_vec(&mut v);
        assert!(v.is_empty());
        let after = unsafe { std::slice::from_raw_parts(p, 16) };
        assert!(after.iter().all(|b| *b == 0), "{after:?}");
        let mut s = String::from("secret");
        let p = s.as_ptr();
        wipe_string(&mut s);
        assert!(unsafe { std::slice::from_raw_parts(p, 6) }.iter().all(|b| *b == 0));
    }

    #[test]
    fn hash_is_salted() {
        let a = Hasher::new();
        let b = Hasher::new();
        assert_eq!(a.hash(&[b"x"]), a.hash(&[b"x"]));
        assert_ne!(a.hash(&[b"x"]), b.hash(&[b"x"]));
        assert_ne!(a.hash(&[b"ab", b"c"]), a.hash(&[b"a", b"bc"]));
    }
}
