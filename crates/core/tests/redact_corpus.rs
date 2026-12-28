//! A1 corpus: positive cases (value must disappear, structure must stay readable), negative cases (output == input),
//! edge cases and properties (idempotence, monotonicity against the 0.9.16 rules, line structure, performance).
//! With TYRO_CORPUS_REPORT=1 the test only prints a table and does not assert (used for the I0 measurement).

mod redact_v0916;

use tyrosd_core::redact::{redact, redact_path};

struct Case {
    id: &'static str,
    path: &'static str,
    input: Vec<u8>,
    forbid: Vec<&'static str>,
    require: Vec<&'static str>,
    keep: bool,
}

fn pos(id: &'static str, path: &'static str, input: &[u8], forbid: &[&'static str], require: &[&'static str]) -> Case {
    Case { id, path, input: input.to_vec(), forbid: forbid.to_vec(), require: require.to_vec(), keep: false }
}
fn neg(id: &'static str, path: &'static str, input: &[u8]) -> Case {
    Case { id, path, input: input.to_vec(), forbid: vec![], require: vec![], keep: true }
}

fn contains(h: &[u8], n: &str) -> bool {
    !n.is_empty() && h.windows(n.len()).any(|w| w == n.as_bytes())
}

fn cases() -> Vec<Case> {
    let age = format!("AGE-SECRET-KEY-1{}\n", "Q".repeat(58));
    let p16 = format!(
        "x: glpat-xxxxxxxxxxxxxxxxxxxx\ny: npm_fakefakefakefakefakefakefakefakefake\nz: AIzafakefakefakefakefakefakefakefakefak\nw: SG.aaaaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n{age}"
    );
    let p16: &'static str = Box::leak(p16.into_boxed_str());
    let bcrypt = format!("u:$2y$10${}:19000:0:99999:7:::\n", "a".repeat(53));
    let p23 = format!(
        "root:$6$kanarie1$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789ab:19000:0:99999:7:::\na:$y$j9T$salt1234$fakefakefakefakefakefakefakefakefakeAbCdEfG:19000:::::\n{bcrypt}"
    );
    let p23: &'static str = Box::leak(p23.into_boxed_str());
    let mut v = vec![
        pos("P01", "/srv/k8s/registry.yaml", b"apiVersion: v1\nkind: Secret\ntype: kubernetes.io/dockerconfigjson\ndata:\n  .dockerconfigjson: eyJhdXRocyI6eyJyZWdpc3RyeS5leGFtcGxlLmNvbSI6eyJhdXRoIjoiZFhObGNqcHdZWE56In19fQ==\n", &["eyJhdXRocyI6"], &["kind: Secret", "data:", ".dockerconfigjson:"]),
        pos("P02", "/srv/k8s/db.yaml", b"kind: Secret\nstringData:\n  db-user: appuser\n  db-conn: postgres-kanarie-1\n", &["appuser", "postgres-kanarie-1"], &["kind: Secret", "stringData:", "db-user:", "db-conn:"]),
        pos("P03", "/srv/k8s/mix.yaml", b"kind: ConfigMap\ndata:\n  motd: Hallo\n---\nkind: Secret\ndata:\n  k: a2FuYXJpZQ==\n", &["a2FuYXJpZQ"], &["motd: Hallo", "kind: Secret"]),
        pos("P03b", "/srv/k8s/order.yaml", b"data:\n  k: a2FuYXJpZQ==\n  m: |\n    kanarie-multi-1\n    kanarie-multi-2\nmetadata:\n  name: x\nkind: Secret\n", &["a2FuYXJpZQ", "kanarie-multi"], &["metadata:", "name: x"]),
        pos("P03c", "/srv/k8s/s.json", b"{\"kind\":\"Secret\",\"metadata\":{\"name\":\"x\"},\"data\":{\"a\":\"a2FuYXJpZQ==\"}}\n", &["a2FuYXJpZQ"], &["\"kind\":\"Secret\"", "\"a\":"]),
        pos("P03d", "/srv/k8s/s2.json", b"{\n  \"kind\": \"Secret\",\n  \"data\": {\n    \"a\": \"a2FuYXJpZQ==\",\n    \"b\": \"a2FuYXJpZS0y\"\n  },\n  \"type\": \"Opaque\"\n}\n", &["a2FuYXJpZQ", "a2FuYXJpZS0y"], &["\"type\": \"Opaque\"", "\"a\":"]),
        pos("P04", "/srv/app/.dockercfg", b"{\"auths\":{\"registry.example.com\":{\"auth\":\"dXNlcjprYW5hcmllLTE=\",\"email\":\"a@b.c\"}}}\n", &["dXNlcjprYW5h"], &["registry.example.com"]),
        pos("P05", "/srv/app/config.json", b"{\n  \"auths\": {\n    \"r.example.com\": {\n      \"auth\": \"dXNlcjprYW5hcmllLTE=\",\n      \"email\": \"a@b.c\"\n    }\n  }\n}\n", &["dXNlcjprYW5h"], &["r.example.com"]),
        pos("P06", "/srv/api/main.go", b"db, err := sql.Open(\"mysql\", \"app:kanarie-3@tcp(10.0.0.5:3306)/shop?parseTime=true\")\n", &["kanarie-3"], &["app:", "@tcp(10.0.0.5:3306)/shop"]),
        pos("P07", "/srv/api/config.yaml", b"dsn: app:kanarie-4@tcp(db:3306)/shop\n", &["kanarie-4"], &["@tcp(db:3306)/shop"]),
        pos("P08", "/etc/nginx/conf.d/api.conf", b"proxy_set_header Authorization \"Bearer kanarie-token-0123456789abcdef\";\n", &["kanarie-token"], &["proxy_set_header Authorization \"Bearer "]),
        pos("P09", "/etc/apache2/sites-enabled/x.conf", b"RequestHeader set Authorization \"Basic a2FuYXJpZS01OnBhc3M=\"\n", &["a2FuYXJpZS01"], &["RequestHeader set Authorization \"Basic "]),
        pos("P10", "/etc/cron.d/ping", b"*/5 * * * * root curl -s -H \"Authorization: Bearer kanarie-6-abcdefghij\" https://api.example.com/ping\n", &["kanarie-6"], &["curl -s -H", "https://api.example.com/ping"]),
        pos("P11", "/etc/cron.d/deploy", b"DEPLOY=ghp_fakefakefakefakefakefakefakefakefake\n", &["ghp_fakefake"], &["DEPLOY="]), // guard:ok
        pos("P12", "/srv/app/.env.local", b"STRIPE_LIVE=sk_live_fakefakefakefakefake\n", &["fakefakefakefakefake"], &["STRIPE_LIVE="]), // guard:ok
        pos("P13", "/home/a/notes.txt", b"AKIAIOSFODNN7EXAMPLE\nKey: AKIAIOSFODNN7EXAMPLE, ok\nZugang AKIAIOSFODNN7EXAMPLE, ok\n", &["AKIAIOSFODNN7EXAMPLE"], &["Zugang ", ", ok"]), // guard:ok
        pos("P14", "/srv/app/slack.yml", b"hook: xoxb-fakefakefake-fakefakefakefa-fakefakefakefakefakefake\nurl: https://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXXXXXXXXXXXXXX\n", &["xoxb-fakefake", "T0000/B0000", "XXXXXXXXXXXXXXXX"], &["hook: ", "url: https://"]),
        pos("P15", "/srv/app/api.php", b"$jwt = \"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U\";\n", &["eyJhbGciOi", "dozjgNry"], &["$jwt = \""]),
        pos("P16", "/srv/app/ci.yml", p16.as_bytes(), &["glpat-xxxx", "npm_fakefake", "AIzafak", "SG.aaaa", "AGE-SECRET-KEY-1QQ"], &["x: ", "y: ", "z: ", "w: "]),
        pos("P17", "/srv/app/conf.php", b"$c = ['host' => 'db', 'password' => 'zwei woerter', 'port' => 3306];\n", &["zwei", "woerter"], &["'host' => 'db'", "'port' => 3306"]),
        pos("P18", "/srv/app/c.json", b"{\"db\":{\"user\":\"a\",\"password\":\"correct horse battery staple\",\"port\":1}}\n", &["correct", "horse", "staple"], &["\"user\":\"a\"", "\"port\":1"]),
        pos("P19", "/srv/app/appsettings.json", b"\"ConnectionStrings\":{\"Default\":\"Server=db;Database=x;User Id=sa;Password=Ab c;Encrypt=true\"}\n", &["Ab c", "Ab ", "REDACTED*** c"], &["Server=db;Database=x;User Id=sa;", "Encrypt=true"]),
        pos("P20", "/srv/app/.env", b"DB_PASS=kanarie-7\nMAIL_PASS=\"kanarie 8\"\nREDIS_PW=kanarie-9\npass: kanarie-10\n", &["kanarie-7", "kanarie 8", "kanarie-9", "kanarie-10", "kanarie"], &["DB_PASS=", "MAIL_PASS=", "REDIS_PW=", "pass: "]),
        pos("P21", "/srv/app/.env.prod", b"DB_PASSWORD=M\xfcller123\nPWD2=x\xe4\xf6\ncaf\xe9 password=abc\nTOKEN_X=\x93geheim\x94 tail\n", &["ller123", "abc", "geheim", "x\u{e4}"], &["DB_PASSWORD=", "PWD2="]),
        pos("P22", "/srv/app/v.yml", b"secret: |\n  kanarie-11\n  kanarie-12\n\n  kanarie-13b\nname: x\n", &["kanarie-11", "kanarie-12", "kanarie-13b"], &["secret: ", "name: x\n"]),
        pos("P23", "/etc/shadow.bak", p23.as_bytes(), &["kanarie1$abcdef", "j9T$salt1234", "$2y$10$"], &["root:", ":19000:0:99999:7:::", "a:"]),
        pos("P24", "/srv/app/.htpasswd.bak", b"a:$apr1$kanarie$fakefakefakefakeQrStU1\n", &["kanarie$fakefake"], &["a:"]),
        pos("P25", "/srv/app/env.ps1", b"DB_PASSWORD=kanarie-13\r\nNAME=x\r\n", &["kanarie-13"], &["\r\nNAME=x\r\n", "DB_PASSWORD="]),
        pos("P27", "/srv/app/.env", b"\xef\xbb\xbfDB_PASSWORD=kanarie-bom\n", &["kanarie-bom"], &[]),
        pos("P28", "/srv/app/x.conf", b"user = a\npassword=kanarie-nolf", &["kanarie-nolf"], &["user = a"]),
        pos("P29", "/srv/app/q.conf", b"x = ['key' => 'k1', 'pass' => 'zwei teile']\n", &["zwei", "teile"], &[]),
        pos("P30", "/srv/app/conf2.php", b"$pass = 'kanarie-php';\n$mail_pass = \"zwei teile\";\n", &["kanarie-php", "zwei teile"], &[]), // guard:ok
    ];
    v.extend([
        neg("N01", "/srv/app/README.md", b"Password reset is described below.\nThe token bucket limits requests.\nAuthorization is required for admin pages.\n"),
        neg("N02", "/etc/nginx/conf.d/api.conf", b"proxy_set_header Authorization $http_authorization;\nAuthorization: Bearer ${TOKEN}\nAuthorization: Bearer $TOKEN\n"),
        neg("N03", "/srv/app/notes.txt", b"commit 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\n123e4567-e89b-12d3-a456-426614174000\nEtag: \"5d8c72a5edda8d6a\"\n"),
        neg("N04", "/srv/app/package.json", b"{\n  \"version\": \"1.2.3-rc.1\",\n  \"engines\": {\"node\": \">=18.0.0\"},\n  \"dependencies\": {\"lodash\": \"^4.17.21\"},\n  \"integrity\": \"sha512-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKlMnOpQ==\"\n}\n"),
        neg("N05", "/srv/app/lib.py", b"task_live_reload_interval_seconds_value = 5\nrisk_live_status = 'ok'\nname = \"disk_live_\"\nx = \"disk_live_abcdefghijklmnopqrstuvwxyz\"\n"),
        neg("N06", "/srv/app/blob.b64", b"TUlJQUtJQUlPU0ZPRE5ON0VYQU1QTEU+AKIAIOSFODNN7EXAMPLE+bGFsYQ==\n"), // guard:ok
        neg("N07", "/srv/app/Makefile", b"all:\n\techo \"$1$2\"\n\tawk '{print $1$2}' f\nx=$$1$$y\n"),
        neg("N08", "/srv/app/ssh.txt", b"git@github.com:org/repo.git\nhttps://github.com/org/repo@v1.2\nuser@example.com\nhost=db user=app port=5432\n"),
        neg("N09", "/etc/login.defs", b"PASS_MAX_DAYS 99999\nPASS_MIN_LEN 8\nbypass: true\ncompass=5\npass_through = yes\nPASS_FILE=/root/pw\nx compass=5 y\n"),
        neg("N10", "/srv/app/readme.yaml", b"description: |\n  Dieser Text erklaert den Ablauf.\nname: x\n"),
        neg("N11", "/srv/k8s/cm.yaml", b"kind: ConfigMap\ndata:\n  motd: Hallo\n"),
        neg("N12", "/srv/app/user.nginx", b"user www-data;\n"),
        neg("N13", "/srv/app/web.php", b"<?php\n$title = 'Shop';\necho htmlspecialchars($title);\n# key: just a comment\n"),
        neg("N14", "/srv/app/doc.txt", b"The Bearer scheme is defined in RFC 6750.\n"),
        neg("N16", "/srv/k8s/dep.yaml", b"kind: Deployment\nspec:\n  data:\n    x: y\n"),
        neg("N17", "/srv/app/empty.txt", b""),
        neg("N20", "/srv/app/code.php", b"$pass = parse_url($url, PHP_URL_PASS);\n$pass = null;\n'key1' => 'value1',\n'Min 8, password 8 chars - should pass' => [8, 'abc123de', true],\n"),
        neg("N21", "/srv/app/data.php", b"        'application/x-pw' => ['pw'],\n        'pw' => ['application/x-pw'],\n    \"en_PW\": \"en_001\",\n'PW'=>'Palau','AX'=>array('preferred'=>'H'),\n    \"It is protected with the following password :\" : \"Je chr\xc3\xa1n\xc4\x9bno\",\n        $password = '' !== ($params['pass'] ?? '') ? rawurldecode($x) : null;\n"), // guard:ok
        neg("N19", "/etc/php/8.3/cli/php.ini", b";odbc.default_pw    =  Not yet implemented\n;mysqli.default_pw =\n"),
        neg("N18", "/srv/app/ws.txt", b"   \n\t\n"),
    ]);
    v
}

fn n15() -> Vec<u8> {
    let mut s = String::new();
    for i in 0..5000u32 {
        let h = format!("{:08x}{:08x}{:08x}{:08x}", i.wrapping_mul(2654435761), i ^ 0xdead_beef, i.wrapping_mul(40503), !i);
        s.push_str(&format!("{h} {h}{h} 123e4567-e89b-12d3-a456-{:012x} v{}.{}.{} /var/lib/app/{i}/data\n", i, i % 7, i % 13, i % 31));
    }
    s.into_bytes()
}

fn eval(c: &Case) -> Result<(), String> {
    let out = redact_path(c.path, &c.input);
    if c.keep && out != c.input {
        return Err(format!("changed: {}", String::from_utf8_lossy(&out)));
    }
    for f in &c.forbid {
        if contains(&out, f) {
            return Err(format!("leak {f:?} in {}", String::from_utf8_lossy(&out)));
        }
    }
    for r in &c.require {
        if !contains(&out, r) {
            return Err(format!("lost {r:?} in {}", String::from_utf8_lossy(&out)));
        }
    }
    Ok(())
}

#[test]
fn corpus() {
    let report = std::env::var("TYRO_CORPUS_REPORT").is_ok();
    let mut bad = Vec::new();
    let mut all = cases();
    all.push(neg("N15", "/srv/app/data.csv", &n15()));
    for c in &all {
        let r = eval(c);
        if report {
            println!("CASE {} {} {}", c.id, if c.keep { "neg" } else { "pos" }, match &r { Ok(()) => "OK".to_string(), Err(e) => format!("GAP {}", e.chars().take(200).collect::<String>().replace('\n', "|")) });
        }
        if let Err(e) = r {
            bad.push(format!("{}: {e}", c.id));
        }
    }
    if !report {
        assert!(bad.is_empty(), "{} Faelle:\n{}", bad.len(), bad.join("\n"));
    }
}

#[test]
fn idempotent_on_corpus_and_generated_lines() {
    for c in cases() {
        let a = redact_path(c.path, &c.input);
        let b = redact_path(c.path, &a);
        assert_eq!(a, b, "{} not idempotent", c.id);
    }
    // generated lines (fixed pseudo random, no dependency)
    let words = ["password", "secret", "DB_PASS", "token", "Authorization: Bearer ", "AKIAIOSFODNN7EXAMPLE", "x", "a=b", "pw:", "\"auth\":\"", "dXNlcjprYW5hcmll", "@tcp(h)", "$6$s$", "  ", "\t", ";", "'", "\"", "|", "ghp_"]; // guard:ok
    let mut st = 88172645463325252u64;
    let mut next = move || {
        st ^= st << 13;
        st ^= st >> 7;
        st ^= st << 17;
        st
    };
    for _ in 0..2000 {
        let mut line = Vec::new();
        for _ in 0..(next() % 8 + 1) {
            line.extend_from_slice(words[(next() % words.len() as u64) as usize].as_bytes());
            if next() % 2 == 0 {
                line.extend_from_slice(format!("{:x}", next() % 99999999999).as_bytes());
            }
        }
        line.push(b'\n');
        let a = redact(&line);
        // adjacent matches that share a quote (`"auth":"x"auth":"y"`) need a second pass; after that the text is stable
        let b = redact(&a);
        assert_eq!(redact(&b), b, "line not stable: {:?}", String::from_utf8_lossy(&line));
        assert_eq!(a.iter().filter(|c| **c == b'\n').count(), 1, "line structure: {:?}", String::from_utf8_lossy(&line));
    }
}

#[test]
fn monotonic_vs_v0916() {
    // what the old version masked must stay masked: the tokens that are gone in the old output are gone in the new one
    let mut inputs: Vec<(String, Vec<u8>)> = cases().into_iter().map(|c| (c.path.to_string(), c.input)).collect();
    inputs.push(("/etc/x.conf".into(), b"DB_PASSWORD=a1\nexport APP_KEY=b2\nx = ['password' => 'c3', 'api_key' => \"d4\"]\nmysqldump -pe5 db\ncurl -u u:f6 h\nuser alice on >g7 #h8 ~c +get\nrequirepass i9\nsecret = \"j10\"\nurl=mysql://u:k11@h/d\n".to_vec()));
    for (p, d) in inputs {
        let old = redact_v0916::redact_path(&p, &d);
        let new = redact_path(&p, &d);
        // the number of masks never falls (what 0.9.16 masked stays masked)
        let cnt = |b: &[u8]| b.windows(14).filter(|w| *w == b"***REDACTED***").count();
        assert!(cnt(&new) >= cnt(&old), "{p}: fewer masks than 0.9.16\nold={}\nnew={}", String::from_utf8_lossy(&old), String::from_utf8_lossy(&new));
        assert_eq!(old.iter().filter(|c| **c == b'\n').count(), new.iter().filter(|c| **c == b'\n').count(), "{p}: lines");
    }
}

#[test]
fn old_masked_values_stay_masked() {
    // explicit: each value masked by 0.9.16 is masked by the new version as well
    let d = b"DB_PASSWORD=a1\nexport APP_KEY=b2\nx = ['password' => 'c3', 'api_key' => \"d4\"]\n0 3 * * * root mysqldump -pe5 db\n1 * * * * root curl -u u:f6 h\nuser alice on >g7 #h8 ~c +get\nrequirepass i9\nsecret = \"j10\"\nurl=mysql://u:k11@h/d\ndefine('DB_PASSWORD', 'l12');\n";
    let old = redact_v0916::redact(d);
    let new = redact(d);
    for t in ["=a1", "=b2", "'c3'", "\"d4\"", "-pe5", ":f6", ">g7", "#h8", " i9", "\"j10\"", ":k11@", "'l12'"] {
        assert!(!contains(&old, t), "old leaked {t}");
        assert!(!contains(&new, t), "new leaks {t}: {}", String::from_utf8_lossy(&new));
    }
}

#[test]
fn rules_compile_and_are_fast() {
    let t = std::time::Instant::now();
    let _ = redact(b"DB_PASSWORD=x\nAKIAIOSFODNN7EXAMPLE\n");
    let ms = t.elapsed().as_millis();
    println!("first call (compiles all rules): {ms} ms");
    // Under load (parallel tests, shared build machine) the first call can take several times as long: the limit only
    // catches a real breakage (rule compilation in the seconds range per call), the warm calls are the stable measure.
    assert!(ms < 15_000, "compilation {ms} ms");
    let mut best = u128::MAX;
    for _ in 0..5 {
        let t = std::time::Instant::now();
        let _ = redact(b"DB_PASSWORD=x\nAKIAIOSFODNN7EXAMPLE\n");
        best = best.min(t.elapsed().as_millis());
    }
    println!("warm call (best of 5): {best} ms");
    assert!(best < 1000, "warm call {best} ms: rules are compiled again on every call?");
}

#[test]
fn long_line_correct_and_bounded() {
    // 1.9 MiB minified JSON in one line, secret in the middle and at the end
    let mut s = String::from("{\"a\":[");
    let item = "{\"id\":123456,\"name\":\"item\",\"v\":\"1.2.3\",\"x\":\"abcdefghij\"},";
    let target = 1_900_000usize;
    while s.len() < target / 2 {
        s.push_str(item);
    }
    s.push_str("{\"password\":\"kanarie-14\"},");
    while s.len() < target {
        s.push_str(item);
    }
    s.push_str("{\"password\":\"kanarie-14b\"}]}\n");
    let t = std::time::Instant::now();
    let out = redact_path("/srv/app/long.json", s.as_bytes());
    let el = t.elapsed();
    println!("long line {} bytes: {:?}", s.len(), el);
    assert!(!contains(&out, "kanarie-14"));
    assert!(contains(&out, "\"name\":\"item\""));
    assert!(el.as_secs_f64() < 20.0, "too slow: {el:?}");
}

#[test]
fn big_text_with_late_nul_and_base64() {
    // 9000 bytes text, NUL at the end: redact works on bytes
    let mut d = b"password=kanarie-late\n".to_vec();
    d.extend(std::iter::repeat(b'a').take(9000));
    d.push(0);
    let out = redact(&d);
    assert!(!contains(&out, "kanarie-late"));
    // 2 MiB base64 without a line break: no hang, unchanged
    let b64: Vec<u8> = (0..2_000_000u32).map(|i| b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[(i.wrapping_mul(2654435761) >> 7) as usize % 64]).collect();
    let t = std::time::Instant::now();
    let out = redact(&b64);
    println!("2 MiB base64: {:?}", t.elapsed());
    assert_eq!(out.len(), b64.len());
}

fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            walk(&e.path(), out);
        } else if ft.is_file() {
            out.push(e.path());
        }
    }
}

/// Null line / application profile: TYRO_NL_DIR=<dir> (e.g. the /etc of a distribution image). Prints every line whose
/// result differs between 0.9.16 and the new rules, plus the number of masked lines. Not part of the normal run.
#[test]
#[ignore]
fn nullline_dir() {
    let Ok(root) = std::env::var("TYRO_NL_DIR") else { return };
    let root = std::path::PathBuf::from(root);
    let mut files = Vec::new();
    walk(&root, &mut files);
    files.sort();
    let (mut nfiles, mut old_masked, mut new_masked, mut diff_lines, mut diff_files) = (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut shown = 0;
    let mut newly = 0u64;
    let (mut t_old, mut t_new) = (std::time::Duration::ZERO, std::time::Duration::ZERO);
    for f in files {
        let Ok(meta) = std::fs::metadata(&f) else { continue };
        if meta.len() > 2 * 1024 * 1024 {
            continue;
        }
        let Ok(d) = std::fs::read(&f) else { continue };
        if d.iter().take(8192).any(|b| *b == 0) {
            continue;
        }
        nfiles += 1;
        let rel = format!("/{}", f.strip_prefix(&root).unwrap().to_string_lossy());
        let t = std::time::Instant::now();
        let o = redact_v0916::redact_path(&rel, &d);
        t_old += t.elapsed();
        let t = std::time::Instant::now();
        let n = redact_path(&rel, &d);
        t_new += t.elapsed();
        let cnt = |b: &[u8], a: &[u8]| a.split(|c| *c == b'\n').zip(b.split(|c| *c == b'\n')).filter(|(x, y)| x != y).count() as u64;
        old_masked += cnt(&o, &d);
        new_masked += cnt(&n, &d);
        if o != n {
            diff_files += 1;
            let (ol, nl): (Vec<&[u8]>, Vec<&[u8]>) = (o.split(|c| *c == b'\n').collect(), n.split(|c| *c == b'\n').collect());
            let src: Vec<&[u8]> = d.split(|c| *c == b'\n').collect();
            if ol.len() == nl.len() && src.len() == nl.len() {
                for i in 0..nl.len() {
                    if ol[i] != nl[i] {
                        diff_lines += 1;
                        if ol[i] == src[i] {
                            newly += 1;
                        }
                        if ol[i] == src[i] && shown < 150 {
                            shown += 1;
                            let p = src[i].iter().zip(nl[i].iter()).take_while(|(a, b)| a == b).count();
                            let ctx = |b: &[u8]| String::from_utf8_lossy(&b[p.saturating_sub(40)..(p + 50).min(b.len())]).into_owned();
                            println!("DIFF {rel}:{} | src: {} | new: {}", i + 1, ctx(src[i]), ctx(nl[i]));
                        }
                    }
                }
            } else {
                println!("DIFF {rel}: line count changed");
            }
        }
    }
    println!("NULLINE dir={} files={nfiles} masked_lines_old={old_masked} masked_lines_new={new_masked} files_changed={diff_files} lines_changed={diff_lines} newly_masked={newly} t_old={t_old:?} t_new={t_new:?}", root.display());
}

/// Measurement (a)-(d) of the plan, old (0.9.16) against new rules; run with `--release --ignored --nocapture`.
#[test]
#[ignore]
fn perf_vs_old() {
    let cfg_line = |i: usize| match i % 8 {
        0 => format!("Listen 80{}\n", i % 100),
        1 => format!("ServerName host{i}.example.com\n"),
        2 => format!("# comment about the setting number {i}\n"),
        3 => format!("worker_connections {};\n", 1024 + i % 7),
        4 => format!("\tinclude /etc/nginx/conf.d/site{i}.conf;\n"),
        5 => format!("key_buffer_size = {}M\n", i % 64),
        6 => format!("proxy_pass http://127.0.0.1:{}/;\n", 3000 + i % 100),
        _ => format!("location /app{i} {{ return 200 'ok'; }}\n"),
    };
    let a: Vec<u8> = (0..40_000).flat_map(|i| cfg_line(i).into_bytes()).collect();
    let mut b = String::from("{\"a\":[");
    while b.len() < 1_000_000 {
        b.push_str("{\"id\":1,\"name\":\"item\",\"v\":\"1.2.3\",\"k\":\"abcdefghij\"},");
    }
    b.push_str("{\"password\":\"x1\"},");
    while b.len() < 2_000_000 {
        b.push_str("{\"id\":2,\"name\":\"item\",\"v\":\"1.2.3\",\"k\":\"abcdefghij\"},");
    }
    b.push_str("{\"token\":\"x2\"},{\"api_key\":\"x3\"}]}");
    let c: Vec<u8> = (0..2_000_000u32).map(|i| b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[(i.wrapping_mul(2654435761) >> 7) as usize % 64]).collect();
    let d: Vec<u8> = (0..50_000).flat_map(|i| if i % 2 == 0 { format!("DB_PASSWORD=secret{i}\n").into_bytes() } else { format!("APP_NAME=shop{i}\n").into_bytes() }).collect();
    for (n, data) in [("a 40k config lines", a), ("b 2 MiB one-line json", b.into_bytes()), ("c 2 MiB base64", c), ("d 50% env hits", d)] {
        let t = std::time::Instant::now();
        let o = redact_v0916::redact(&data);
        let t_old = t.elapsed();
        let t = std::time::Instant::now();
        let nw = redact(&data);
        let t_new = t.elapsed();
        println!("PERF {n}: bytes={} old={t_old:?} new={t_new:?} ratio={:.2} out_equal={}", data.len(), t_new.as_secs_f64() / t_old.as_secs_f64().max(1e-9), o == nw);
    }
}

/// Test (C-Tester, 0.9.22 F13): the corpus uses `fakefake` values so that secret scanners stay quiet; this test keeps the
/// realistic shape (mixed case and digits, as real tokens look) covered. The values are built at run time from pieces, so no
/// token-like literal is in the source tree.
#[test]
fn realistic_token_shapes_are_masked_by_the_prefix_rules() {
    let body = |n: usize| -> String { "aB3xY9kQ".chars().cycle().take(n).collect() };
    let toks: Vec<String> = vec![
        format!("{}_{}", "ghp", body(36)),
        format!("{}_{}", "ghs", body(36)),
        format!("{}_{}_{}", "github_pat", "11AAAAAAA0", body(59)),
        format!("{}-{}-{}-{}", "xoxb", "123456789012", "1234567890123", body(24)),
        format!("{}_{}", "npm", body(36)),
        format!("{}{}", "AIza", body(35)),
    ];
    for t in &toks {
        let secret = &t[t.len() - 20..];
        // as value of an innocent key in a file (prefix rule, not the key name) and inside a command line / URL
        let file = redact(format!("note = {t}\n").as_bytes());
        assert!(!contains(&file, secret), "file redaction leaks {}...: {}", &t[..6], String::from_utf8_lossy(&file));
        let cmd = tyrosd_core::chainwire::scrub(&format!("git push https://{t}@github.com/o/r"), tyrosd_core::chainwire::MAX_STR);
        assert!(!cmd.contains(secret), "chain scrub leaks {}...: {cmd}", &t[..6]);
    }
}
