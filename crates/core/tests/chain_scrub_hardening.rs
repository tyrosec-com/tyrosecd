//! Counter-tests for the chain redaction (`chainwire`): time bounds on hostile input, a fuzz of the document check, and the paths
//! (the shared word-by-word corpus lives in `testdata/chain-redact-v1.json` and runs in the agent and in the ingest).
//! Adapted from the review's survey.

use tyrosd_core::chainwire::{normalize, parse, scrub, scrub_file, scrub_path, MAX_STR};

#[test]
fn request_paths_lose_parameters_query_and_secret_looking_segments() {
    for (p, bad) in [
        ("/a.php;jsessionid=fakefakefake", "fakefakefake"),
        ("/a.php%3Ftoken=fakefakefake", "fakefakefake"),
        ("/a.php\u{ff1f}token=fakefakefake", "fakefakefake"),
        ("/x;token=fakefakefake/y.php", "fakefakefake"),
        ("/a.php#access_token=fakefakefake", "fakefakefake"),
        ("/a/Fakefake99token0123456789abcdef/x.php", "Fakefake99token0123456789abcdef"),
        ("/reset/AbCdEfGh0123456789IjKlMnOp", "AbCdEfGh0123456789IjKlMnOp"),
        ("/a\u{200b}.php?x=fakefakefake", "fakefakefake"),
    ] {
        let o = scrub_path(p);
        assert!(!o.contains(bad), "`{p}` -> `{o}`");
        assert!(o.chars().all(|c| !c.is_control()));
        assert_eq!(scrub_path(&o), o, "`{p}`: not stable");
    }
    // what must stay readable: a web shell with a random name is the evidence
    assert_eq!(scrub_path("/uploads/a8F3k2Zq9XwL5mP1bC7dE4g.php?x=1"), "/uploads/a8F3k2Zq9XwL5mP1bC7dE4g.php");
    assert_eq!(scrub_path("/wp-content/uploads/2026/12/shell.php"), "/wp-content/uploads/2026/12/shell.php");
    // an override character is shown, and the text behind it is not cut as if it were a query
    assert_eq!(scrub_path("/up/\u{202e}x.php"), "/up/?x.php");
}

#[test]
fn file_names_keep_their_look_but_not_their_secrets() {
    assert_eq!(scrub_file("/var/www/html/uploads/a8F3k2Zq9XwL5mP1bC7dE4g.php", 300), "/var/www/html/uploads/a8F3k2Zq9XwL5mP1bC7dE4g.php");
    assert!(!scrub_file("/home/u/.mysql_password=fakefakefake", 300).contains("fakefakefake"));
    assert!(!scrub_file("/tmp/https://u:fakefakefake@h/x", 300).contains("fakefakefake"));
    // 40 characters and more of such a word are masked whatever it is
    assert!(!scrub_file(&format!("/tmp/{}.php", "aB3".repeat(20)), 300).contains(&"aB3".repeat(20)));
}

#[test]
fn a_long_hostile_text_is_cut_before_the_patterns_and_is_fast() {
    // a secret behind the first 1200 characters is cut, not found by luck
    let s = format!("{} --password fakefakefake", "a ".repeat(700));
    assert!(!scrub(&s, MAX_STR).contains("fakefakefake"));
    let inputs = vec![
        format!("mysql {}", "- p ".repeat(300)),
        format!("curl {}", " -u a".repeat(240)),
        format!("a://{}", ":".repeat(1200)),
        format!("a://u{}@", ":".repeat(600)),
        "A".repeat(1200),
        format!("{}=", "pass".repeat(300)),
        format!("htpasswd {}", "-b ".repeat(400)),
        format!("-----BEGIN {} PRIVATE KEY-----", "A ".repeat(500)),
        format!("authorization: {}", " ".repeat(1100)),
        format!("'{}", "x ".repeat(600)),
        format!("%{}", "4".repeat(1100)),
        format!("{}", "%41".repeat(400)),
        format!("echo {} | base64", "a".repeat(1100)),
        format!("--p\u{0430}ss{}", " -x".repeat(350)),
    ];
    for i in inputs {
        let t = std::time::Instant::now();
        let o = scrub(&i, MAX_STR);
        let d = t.elapsed();
        assert!(d.as_millis() < 1500, "{}ms for len {}", d.as_millis(), i.len());
        assert!(o.chars().count() <= MAX_STR);
        assert_eq!(scrub(&o, MAX_STR), o, "not stable for `{}`", i.chars().take(40).collect::<String>());
    }
}

#[test]
fn the_document_check_survives_mutated_input_and_stays_stable() {
    let base: serde_json::Value = serde_json::from_str(include_str!("../../../proto/chain-v1.example.json")).unwrap();
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let bytes = serde_json::to_string(&base).unwrap().into_bytes();
    let mut accepted = 0;
    for _ in 0..6_000 {
        let mut b = bytes.clone();
        for _ in 0..(1 + rnd() % 4) {
            let i = (rnd() as usize) % b.len();
            match rnd() % 4 {
                0 => b[i] = (rnd() & 0xff) as u8,
                1 => {
                    b.remove(i);
                }
                2 => b.insert(i, b"{}[]\":,\\\xe2\x80\xae9-"[(rnd() % 13) as usize]),
                _ => {
                    let j = (rnd() as usize) % b.len();
                    b.swap(i, j)
                }
            }
        }
        if let Ok(t) = String::from_utf8(b) {
            if let Ok(v) = parse(&t) {
                accepted += 1;
                assert_eq!(normalize(&v).unwrap(), v, "normalize is not stable");
            }
        }
    }
    assert!(accepted > 10, "the fuzz never got a valid document through ({accepted}): it tests nothing");
    // depth and size bombs are refused
    assert!(parse(&format!("{}{}", "[".repeat(100_000), "]".repeat(100_000))).is_err());
    assert!(parse(&format!("{{\"a\":{}}}", "1".repeat(20_000))).is_err());
}
