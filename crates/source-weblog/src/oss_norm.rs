//! Small normalisation after the ModSecurity transformations (only what the converted request patterns need).
//! Bytes outside UTF-8 are replaced lossily.

/// None = unchanged (the value can be shared)
pub fn apply_opt(name: &str, s: &str) -> Option<String> {
    let l = name.to_ascii_lowercase();
    let pre_unchanged = match l.as_str() {
        "urldecodeuni" | "urldecode" => !s.bytes().any(|c| c == b'%' || c == b'+'),
        "lowercase" => !s.bytes().any(|c| c.is_ascii_uppercase()) && s.is_ascii(),
        "uppercase" => !s.bytes().any(|c| c.is_ascii_lowercase()) && s.is_ascii(),
        "removenulls" | "replacenulls" => !s.contains('\0'),
        "htmlentitydecode" => !s.contains('&'),
        "jsdecode" | "escapeseqdecode" | "cssdecode" => !s.contains('\\'),
        "replacecomments" => !s.contains("/*"),
        "utf8tounicode" => s.is_ascii(),
        "compresswhitespace" => !s.bytes().any(|c| c.is_ascii_whitespace() && c != b' ') && !s.contains("  "),
        "removewhitespace" => !s.bytes().any(|c| c.is_ascii_whitespace()),
        _ => false,
    };
    if pre_unchanged {
        return None;
    }
    let r = apply(name, s);
    if r == s {
        None
    } else {
        Some(r)
    }
}

pub fn apply(name: &str, s: &str) -> String {
    match name.to_ascii_lowercase().as_str() {
        "urldecodeuni" => url_decode(s, true),
        "urldecode" => url_decode(s, false),
        "lowercase" => s.to_lowercase(),
        "uppercase" => s.to_uppercase(),
        "removenulls" => s.replace('\0', ""),
        "replacenulls" => s.replace('\0', " "),
        "compresswhitespace" => compress_ws(s),
        "removewhitespace" => s.chars().filter(|c| !c.is_whitespace()).collect(),
        "htmlentitydecode" => html_decode(s),
        "jsdecode" | "escapeseqdecode" => js_decode(s),
        "cssdecode" => css_decode(s),
        "cmdline" => cmd_line(s),
        "normalizepath" => normalize_path(s),
        "normalizepathwin" => normalize_path(&s.replace('\\', "/")),
        "replacecomments" => replace_comments(s),
        "removecommentschar" => s.replace("/*", "").replace("*/", "").replace("--", "").replace('#', ""),
        "trim" => s.trim().to_string(),
        "trimleft" => s.trim_start().to_string(),
        "trimright" => s.trim_end().to_string(),
        "hexdecode" => hex_decode(s),
        "base64decode" => b64_decode(s),
        "utf8tounicode" => utf8_to_unicode(s),
        _ => s.to_string(),
    }
}

fn hexv(b: u8) -> Option<u32> {
    (b as char).to_digit(16)
}

fn fullwidth(v: u32) -> u32 {
    if (0xff01..=0xff5e).contains(&v) {
        v - 0xfee0
    } else {
        v
    }
}

pub fn url_decode(s: &str, uni: bool) -> String {
    if !s.bytes().any(|c| c == b'%' || c == b'+') {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if b[i] == b'%' && uni && i + 5 < b.len() && (b[i + 1] == b'u' || b[i + 1] == b'U') && (2..6).all(|k| hexv(b[i + k]).is_some()) {
            let v = (2..6).fold(0u32, |a, k| a * 16 + hexv(b[i + k]).unwrap());
            let mut tmp = [0u8; 4];
            out.extend_from_slice(char::from_u32(fullwidth(v)).unwrap_or('?').encode_utf8(&mut tmp).as_bytes());
            i += 6;
        } else if b[i] == b'%' && i + 2 < b.len() && hexv(b[i + 1]).is_some() && hexv(b[i + 2]).is_some() {
            out.push((hexv(b[i + 1]).unwrap() * 16 + hexv(b[i + 2]).unwrap()) as u8);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn compress_ws(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    let mut prev = false;
    for c in s.chars() {
        if c.is_whitespace() {
            if !prev {
                o.push(' ');
            }
            prev = true;
        } else {
            o.push(c);
            prev = false;
        }
    }
    o
}

fn html_decode(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let b: Vec<char> = s.chars().collect();
    let mut o = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == '&' {
            if i + 2 < b.len() && b[i + 1] == '#' {
                let (hex, st) = if b[i + 2] == 'x' || b[i + 2] == 'X' { (true, i + 3) } else { (false, i + 2) };
                let radix = if hex { 16 } else { 10 };
                let mut j = st;
                let mut v: u32 = 0;
                while j < b.len() && j - st < 8 && b[j].is_digit(radix) {
                    v = v.wrapping_mul(radix).wrapping_add(b[j].to_digit(radix).unwrap());
                    j += 1;
                }
                if j > st {
                    o.push(char::from_u32(v).unwrap_or('?'));
                    i = if j < b.len() && b[j] == ';' { j + 1 } else { j };
                    continue;
                }
            }
            let rest: String = b[i..(i + 7).min(b.len())].iter().collect();
            let mut done = false;
            for (n, c) in [("&quot;", '"'), ("&amp;", '&'), ("&lt;", '<'), ("&gt;", '>'), ("&nbsp;", '\u{a0}'), ("&apos;", '\'')] {
                if rest.starts_with(n) {
                    o.push(c);
                    i += n.len();
                    done = true;
                    break;
                }
            }
            if done {
                continue;
            }
        }
        o.push(b[i]);
        i += 1;
    }
    o
}

fn js_decode(s: &str) -> String {
    if !s.contains('\\') {
        return s.to_string();
    }
    let b: Vec<char> = s.chars().collect();
    let mut o = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != '\\' || i + 1 >= b.len() {
            o.push(b[i]);
            i += 1;
            continue;
        }
        let c = b[i + 1];
        if (c == 'u' || c == 'U') && i + 5 < b.len() && b[i + 2..i + 6].iter().all(|x| x.is_ascii_hexdigit()) {
            let v = u32::from_str_radix(&b[i + 2..i + 6].iter().collect::<String>(), 16).unwrap();
            o.push(char::from_u32(fullwidth(v)).unwrap_or('?'));
            i += 6;
        } else if (c == 'x' || c == 'X') && i + 3 < b.len() && b[i + 2].is_ascii_hexdigit() && b[i + 3].is_ascii_hexdigit() {
            let v = u32::from_str_radix(&b[i + 2..i + 4].iter().collect::<String>(), 16).unwrap();
            o.push(char::from_u32(v).unwrap_or('?'));
            i += 4;
        } else if ('0'..='7').contains(&c) {
            let mut j = i + 1;
            let mut v = 0u32;
            while j < b.len() && j < i + 4 && ('0'..='7').contains(&b[j]) {
                v = v * 8 + b[j].to_digit(8).unwrap();
                j += 1;
            }
            o.push(char::from_u32(v & 0xff).unwrap_or('?'));
            i = j;
        } else {
            o.push(match c {
                'a' => '\x07',
                'b' => '\x08',
                'f' => '\x0c',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'v' => '\x0b',
                other => other,
            });
            i += 2;
        }
    }
    o
}

fn css_decode(s: &str) -> String {
    if !s.contains('\\') {
        return s.to_string();
    }
    let b: Vec<char> = s.chars().collect();
    let mut o = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == '\\' && i + 1 < b.len() {
            let mut j = i + 1;
            let mut v = 0u32;
            while j < b.len() && j < i + 7 && b[j].is_ascii_hexdigit() {
                v = v * 16 + b[j].to_digit(16).unwrap();
                j += 1;
            }
            if j > i + 1 {
                o.push(char::from_u32(fullwidth(v)).unwrap_or('?'));
                if j < b.len() && b[j].is_whitespace() {
                    j += 1;
                }
                i = j;
            } else {
                o.push(b[i + 1]);
                i += 2;
            }
        } else {
            o.push(b[i]);
            i += 1;
        }
    }
    o
}

fn cmd_line(s: &str) -> String {
    // ModSecurity cmdLine: delete \ " ' ^; delete blanks before / and (; , ; -> blank; compress blanks; lower case
    let mut t = String::with_capacity(s.len());
    let mut prev_space = false;
    for c in s.chars() {
        match c {
            '\\' | '"' | '\'' | '^' => continue,
            ',' | ';' | ' ' | '\t' | '\n' | '\r' => {
                if !prev_space {
                    t.push(' ');
                }
                prev_space = true;
            }
            '/' | '(' => {
                if prev_space && t.ends_with(' ') {
                    t.pop();
                }
                t.push(c);
                prev_space = false;
            }
            _ => {
                t.extend(c.to_lowercase());
                prev_space = false;
            }
        }
    }
    t
}

fn normalize_path(s: &str) -> String {
    let abs = s.starts_with('/');
    let mut st: Vec<&str> = Vec::new();
    let segs: Vec<&str> = s.split('/').collect();
    let n = segs.len();
    for (i, seg) in segs.iter().enumerate() {
        match *seg {
            "" if i != 0 && i != n - 1 => {}
            "." => {}
            ".." => {
                if st.last().is_some_and(|x| *x != ".." && !x.is_empty()) {
                    st.pop();
                } else if !abs {
                    st.push("..");
                }
            }
            x => st.push(x),
        }
    }
    let mut r = st.join("/");
    if abs && !r.starts_with('/') {
        r.insert(0, '/');
    }
    if (s.ends_with("/.") || s.ends_with("/..")) && !r.ends_with('/') {
        r.push('/');
    }
    r
}

fn replace_comments(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    let mut r = s;
    while let Some(p) = r.find("/*") {
        o.push_str(&r[..p]);
        o.push(' ');
        match r[p + 2..].find("*/") {
            Some(q) => r = &r[p + 2 + q + 2..],
            None => return o,
        }
    }
    o.push_str(r);
    o
}

fn hex_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut o = Vec::new();
    let mut i = 0;
    while i + 1 < b.len() {
        if let (Some(h), Some(l)) = (hexv(b[i]), hexv(b[i + 1])) {
            o.push((h * 16 + l) as u8);
            i += 2;
        } else {
            return s.to_string();
        }
    }
    String::from_utf8_lossy(&o).into_owned()
}

fn b64_decode(s: &str) -> String {
    let mut buf = 0u32;
    let mut bits = 0;
    let mut o = Vec::new();
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => continue,
        } as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            o.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    String::from_utf8_lossy(&o).into_owned()
}

fn utf8_to_unicode(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        if (c as u32) < 0x80 {
            o.push(c);
        } else {
            o.push_str(&format!("%u{:04x}", c as u32));
        }
    }
    o
}
