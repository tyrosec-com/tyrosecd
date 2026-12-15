#![allow(dead_code)]
//! Redaction: masks secret values before a diff is produced.
//! Works line by line on bytes (Latin-1 safe).
//!
//! Security review H6: default for all uploaded texts; assignments of the form `NAME=…`/`name: …` whose name
//! looks like a key/password/token (`APP_KEY`, `PrivateKey`, `client-key-data`, `PASSPHRASE` …) are masked up
//! to the end of the line – not just up to the first space.

use regex::bytes::Regex;
use std::sync::OnceLock;

pub const MASK: &[u8] = b"***REDACTED***";

/// Line is an assignment to a secret name → mask the value up to the end of the line.
/// Group 1 = everything up to and including the separator; the rest is replaced.
fn assignment() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r#"(?i)^(\s*(?:export\s+|set\s+|-\s+)?["']?[A-Za-z0-9_.\-]*(?:key|passphrase|password|passwd|pwd|bindpw|authtok|secret|token|psk|credentials?|auth)(?:[_.\-][A-Za-z0-9_.\-]*)?["']?\s*(?:=>|=|:)\s*)\S.*$"#,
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
        Regex::new(r#"^(\s*(?:requirepass|masterauth|password|passwd|auth_pass|bindpw|rootbindpw|rootpwmodpw|ldap_default_authtok|tls_key_pass|sasl_password|smtp_pass|secret)[ \t]+)\S.*$"#)
            .expect("Redaction-Regex")
    })
}

/// redis ACL: `user name on >plaintext #sha256 …` → mask passwords (`>…`, `<…`) and hashes (`#…`, `!…`)
fn redis_user() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r#"(\s)([><#!])(\S+)"#).expect("Redaction-Regex"))
}

/// strongSwan/libreswan `ipsec.secrets`: `[ids] : PSK|RSA|ECDSA|EAP|XAUTH|… secret` → mask everything after the `:`
fn ipsec_secret() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r#"^([^#]*?(?:^|\s):\s*)(?:PSK|RSA|ECDSA|BLISS|EAP|XAUTH|NTLM|P12|PKCS8|PKCS12|PIN|PPK)\b.*$"#).expect("Redaction-Regex")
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

fn rules() -> &'static [Regex] {
    static R: OnceLock<Vec<Regex>> = OnceLock::new();
    R.get_or_init(|| {
        [
            // PHP define('DB_PASSWORD', 'value');  WordPress salts likewise
            r#"(?i)(define\(\s*['"][A-Z_]*(PASSWORD|_KEY|_SALT|SECRET|TOKEN|PASSPHRASE)['"]\s*,\s*['"])([^'"]*)(['"])"#,
            // KEY=value, key: value, "key" => "value" (in the middle of a line, e.g. PHP arrays)
            r#"(?i)((?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|auth_?(?:token|key|pass)|[a-z0-9]*_key)[A-Za-z0-9_\-]*['"]?\s*(?:=>|=|:)\s*['"]?)([^'"\s,;]+)(['"]?)"#,
            // URLs with credentials: scheme://user:pass@host
            r#"([a-z][a-z0-9+.\-]*://[^:/\s]+:)([^@/\s]+)(@)"#,
            // passwords on command lines (cron lines, unit files, scripts): `mysqldump -pSECRET`, `sshpass -p SECRET`,
            // `--requirepass SECRET`, `curl -u user:SECRET` (variable references `$PW` stay readable)
            r#"(\b(?:mysql|mysqldump|mysqladmin|mysqlpump|mariadb|mariadb-dump|mariadb-admin)\s(?:[^\n|;&]*?\s)?-p)([^\s"'$`][^\s]*)"#,
            r#"(\bsshpass\s+(?:-\S+\s+)*?-p\s*)([^\s"'$`]\S*)"#,
            r#"(--requirepass\s+)([^\s"'$`]\S*)"#,
            r#"(\bcurl\s(?:[^\n|;&]*?\s)?(?:-u|--user)\s+[^\s:]+:)([^\s"'$`]\S*)"#,
        ]
        .iter()
        .map(|r| Regex::new(r).expect("Redaction-Regex"))
        .collect()
    })
}

/// Masks secrets. PEM private key blocks are replaced entirely.
pub fn redact(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut in_pem = false;
    let mut in_ovpn: Option<&'static str> = None;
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
        let is_comment = body.iter().find(|b| !b.is_ascii_whitespace()).is_some_and(|b| *b == b'#' || *b == b';');
        if !is_comment {
            if let Some(c) = assignment().captures(body).or_else(|| keyword_value().captures(body)).or_else(|| ipsec_secret().captures(body)) {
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
        for (i, re) in rules().iter().enumerate() {
            l = re
                .replace_all(&l, |c: &regex::bytes::Captures| {
                    let mut v = Vec::new();
                    v.extend_from_slice(&c[1]);
                    v.extend_from_slice(MASK);
                    // last group = closing character
                    let last = if i == 0 { 4 } else { 3 };
                    if let Some(m) = c.get(last) {
                        v.extend_from_slice(m.as_bytes());
                    }
                    v
                })
                .into_owned();
        }
        out.extend_from_slice(&l);
        out.extend_from_slice(eol);
    }
    out
}

/// `user <name> on|off … >pw` (redis.conf / users.acl) – not every line starting with "user" (nginx: `user www-data;`)
fn is_redis_acl(body: &[u8]) -> bool {
    let mut t = body.split(|b| b.is_ascii_whitespace()).filter(|t| !t.is_empty());
    t.next() == Some(b"user".as_slice())
        && t.next().is_some()
        && t.any(|w| matches!(w, b"on" | b"off" | b"nopass" | b"resetpass" | b"reset") || w.starts_with(b"+") || w.starts_with(b"~"))
}

/// Masking with knowledge of the file name: formats whose secret is at a fixed position
/// without a recognizable name before it – `chap-secrets`/`pap-secrets` (3rd column), Postfix `sasl_passwd`
/// (`host user:password`), OpenVPN `auth-user-pass` files (user, password). Always followed by `redact`.
/// For container paths only the file name/folder is considered – the prefix does not interfere.
pub fn redact_path(path: &str, data: &[u8]) -> Vec<u8> {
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
    } else {
        None
    };
    match pre {
        Some(p) => redact(&p),
        None => redact(data),
    }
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

