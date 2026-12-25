use super::*;
use crate::update::{fetch_release, FileInfo, Manifest};
use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

/// Request seen by the test server: path, Range header, Accept-Encoding header
type Seen = (String, Option<String>, Option<String>);

#[derive(Default)]
struct Opts {
    range: bool,
    /// cut the first `cut_times` bodies of every file after this many bytes
    cut_after: Option<usize>,
    cut_times: usize,
    /// pause between 4 KiB chunks
    slow_ms: u64,
    /// send this many extra bytes
    extra: usize,
    /// stall after this many bytes (idle timeout)
    stall_after: Option<usize>,
}

struct Srv {
    base: String,
    seen: Arc<Mutex<Vec<Seen>>>,
}

fn serve(files: HashMap<String, Vec<u8>>, o: Opts) -> Srv {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let (seen2, cuts, o) = (seen.clone(), Arc::new(Mutex::new(HashMap::<String, usize>::new())), Arc::new(o));
    let files = Arc::new(files);
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let (files, seen, cuts, o) = (files.clone(), seen2.clone(), cuts.clone(), o.clone());
            std::thread::spawn(move || handle(s, &files, &seen, &cuts, &o));
        }
    });
    Srv { base, seen }
}

fn handle(mut s: TcpStream, files: &HashMap<String, Vec<u8>>, seen: &Mutex<Vec<Seen>>, cuts: &Mutex<HashMap<String, usize>>, o: &Opts) {
    use std::io::Write;
    let mut r = BufReader::new(s.try_clone().unwrap());
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    let path = line.split_whitespace().nth(1).unwrap_or("/").trim_start_matches('/').to_string();
    let (mut range, mut ae) = (None, None);
    loop {
        let mut h = String::new();
        if r.read_line(&mut h).unwrap_or(0) == 0 || h.trim().is_empty() {
            break;
        }
        let l = h.to_ascii_lowercase();
        if let Some(v) = l.strip_prefix("range:") {
            range = Some(v.trim().to_string());
        }
        if let Some(v) = l.strip_prefix("accept-encoding:") {
            ae = Some(v.trim().to_string());
        }
    }
    seen.lock().unwrap().push((path.clone(), range.clone(), ae));
    let Some(data) = files.get(&path) else {
        let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return;
    };
    let mut start = 0usize;
    let mut head = String::from("HTTP/1.1 200 OK\r\n");
    if o.range {
        if let Some(a) = range.as_deref().and_then(|v| v.strip_prefix("bytes=")).and_then(|v| v.strip_suffix('-')).and_then(|v| v.parse::<usize>().ok()) {
            if a >= data.len() {
                let _ = s.write_all(format!("HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", data.len()).as_bytes());
                return;
            }
            start = a;
            head = "HTTP/1.1 206 Partial Content\r\n".into();
            head += &format!("Content-Range: bytes {a}-{}/{}\r\n", data.len() - 1, data.len());
        }
        head += "Accept-Ranges: bytes\r\n";
    }
    head += "ETag: \"abc\"\r\n";
    let body = &data[start..];
    head += &format!("Content-Length: {}\r\nConnection: close\r\n\r\n", body.len() + o.extra);
    let _ = s.write_all(head.as_bytes());
    let cut = {
        let mut c = cuts.lock().unwrap();
        let n = c.entry(path.clone()).or_insert(0);
        let cut = o.cut_after.is_some() && *n < o.cut_times;
        if cut {
            *n += 1;
        }
        cut
    };
    let limit = if cut { o.cut_after.unwrap().min(body.len()) } else { body.len() };
    let mut sent = 0;
    for ch in body[..limit].chunks(4096) {
        if let Some(st) = o.stall_after {
            if sent >= st {
                std::thread::sleep(Duration::from_secs(5));
                return;
            }
        }
        if s.write_all(ch).is_err() {
            return;
        }
        sent += ch.len();
        if o.slow_ms > 0 {
            std::thread::sleep(Duration::from_millis(o.slow_ms));
        }
    }
    if !cut && o.extra > 0 {
        let _ = s.write_all(&vec![0u8; o.extra]);
    }
    let _ = s.flush();
}

fn data(n: usize) -> Vec<u8> {
    // incompressible-ish, deterministic
    let mut x = 0x1234_5678_9abc_def0u64;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}
fn sha(b: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(b))
}
fn cfg() -> DlCfg {
    DlCfg { connect: Duration::from_secs(2), idle: Duration::from_millis(600), total: Duration::from_secs(20), connections: 5, fast: true }
}
fn map(v: &[(&str, Vec<u8>)]) -> HashMap<String, Vec<u8>> {
    v.iter().map(|(k, d)| (k.to_string(), d.clone())).collect()
}
fn target(base: &str, name: &str, d: &[u8]) -> Target {
    Target { url: format!("{base}/{name}"), size: d.len() as u64, sha256: sha(d) }
}
fn tmp() -> (tempfile::TempDir, String) {
    let d = tempfile::tempdir().unwrap();
    let s = d.path().to_str().unwrap().to_string();
    (d, s)
}

#[test]
fn plain_download_is_verified_and_asks_for_identity() {
    let d = data(300_000);
    let s = serve(map(&[("f", d.clone())]), Opts { range: true, ..Default::default() });
    let (_t, dd) = tmp();
    let p = download(&target(&s.base, "f", &d), &dd, &cfg()).unwrap();
    assert_eq!(std::fs::read(p).unwrap(), d);
    let seen = s.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].2.as_deref(), Some("identity"), "no transparent coding in the update download");
}

#[test]
fn an_interrupted_download_is_continued_with_range() {
    let d = data(500_000);
    let s = serve(map(&[("f", d.clone())]), Opts { range: true, cut_after: Some(120_000), cut_times: 2, ..Default::default() });
    let (_t, dd) = tmp();
    let p = download(&target(&s.base, "f", &d), &dd, &cfg()).unwrap();
    assert_eq!(sha(&std::fs::read(p).unwrap()), sha(&d));
    let seen = s.seen.lock().unwrap();
    assert_eq!(seen.len(), 3);
    assert!(seen[0].1.is_none());
    assert!(seen[1].1.as_deref().unwrap().starts_with("bytes=") && seen[1].1.as_deref() != Some("bytes=0-"));
    assert!(seen[2].1.is_some(), "never started from 0 again");
}

#[test]
fn a_part_from_an_earlier_round_is_continued_across_calls() {
    let d = data(400_000);
    let s = serve(map(&[("f", d.clone())]), Opts { range: true, cut_after: Some(100_000), cut_times: 100, ..Default::default() });
    let (_t, dd) = tmp();
    let mut c = cfg();
    c.connections = 2;
    let t = target(&s.base, "f", &d);
    let e = download(&t, &dd, &c).unwrap_err();
    assert!(e.kind == Kind::Transient && e.new_bytes > 0, "{e}");
    let anyhow_e = anyhow::Error::new(e);
    assert!(made_progress(&anyhow_e) && crate::update::is_transient(&anyhow_e));
    // pause after progress: about 5 minutes, not 10-15
    let p = crate::update::pause_after_failure(&anyhow_e, 5);
    assert!(p >= Duration::from_secs(300) && p <= Duration::from_secs(361), "{p:?}");
    // the server now behaves: the next round only fetches the rest
    let s2 = serve(map(&[("f", d.clone())]), Opts { range: true, ..Default::default() });
    let t2 = Target { url: format!("{}/f", s2.base), ..t };
    let p = download(&t2, &dd, &cfg()).unwrap();
    assert_eq!(sha(&std::fs::read(p).unwrap()), sha(&d));
    let seen = s2.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].1.is_some(), "continued, not restarted");
}

#[test]
fn a_server_without_range_support_is_handled_from_the_beginning() {
    let d = data(300_000);
    let s = serve(map(&[("f", d.clone())]), Opts { range: false, cut_after: Some(50_000), cut_times: 1, ..Default::default() });
    let (_t, dd) = tmp();
    let p = download(&target(&s.base, "f", &d), &dd, &cfg()).unwrap();
    assert_eq!(sha(&std::fs::read(p).unwrap()), sha(&d));
}

#[test]
fn wrong_content_fails_the_hash_and_leaves_no_part() {
    let d = data(100_000);
    let mut bad = d.clone();
    bad[777] ^= 1;
    let s = serve(map(&[("f", bad)]), Opts::default());
    let (_t, dd) = tmp();
    let e = download(&target(&s.base, "f", &d), &dd, &cfg()).unwrap_err();
    assert_eq!(e.kind, Kind::Integrity);
    assert!(!is_transient_dl(&anyhow::Error::new(e)), "no repeat of a hash failure");
    assert!(std::fs::read_dir(dl_dir(&dd)).unwrap().flatten().all(|f| !f.file_name().to_string_lossy().ends_with(".part")));
}

#[test]
fn a_garbage_part_is_dropped_and_the_download_starts_again() {
    let d = data(200_000);
    let s = serve(map(&[("f", d.clone())]), Opts { range: true, ..Default::default() });
    let (_t, dd) = tmp();
    let t = target(&s.base, "f", &d);
    std::fs::create_dir_all(dl_dir(&dd)).unwrap();
    std::fs::write(dl_dir(&dd).join(format!("{}.part", t.key())), vec![7u8; 50_000]).unwrap();
    let p = download(&t, &dd, &cfg()).unwrap();
    assert_eq!(sha(&std::fs::read(p).unwrap()), sha(&d));
}

#[test]
fn more_data_than_the_manifest_allows_is_refused() {
    let d = data(100_000);
    let s = serve(map(&[("f", d.clone())]), Opts { extra: 5000, ..Default::default() });
    let (_t, dd) = tmp();
    let e = download(&target(&s.base, "f", &d), &dd, &cfg()).unwrap_err();
    assert_eq!(e.kind, Kind::Limit);
}

#[test]
fn a_stalled_connection_ends_after_the_idle_time_not_the_total_time() {
    let d = data(200_000);
    let s = serve(map(&[("f", d.clone())]), Opts { stall_after: Some(40_000), ..Default::default() });
    let (_t, dd) = tmp();
    let mut c = cfg();
    c.connections = 1;
    let t0 = Instant::now();
    let e = download(&target(&s.base, "f", &d), &dd, &c).unwrap_err();
    assert!(t0.elapsed() < Duration::from_secs(4), "{:?}", t0.elapsed());
    assert!(e.kind == Kind::Transient && e.new_bytes > 0, "{e}");
}

#[test]
fn a_slow_but_steady_download_completes() {
    // every read arrives within the idle time: no fixed overall limit cuts it
    let d = data(200_000);
    let s = serve(map(&[("f", d.clone())]), Opts { slow_ms: 30, ..Default::default() });
    let (_t, dd) = tmp();
    let p = download(&target(&s.base, "f", &d), &dd, &cfg()).unwrap();
    assert_eq!(sha(&std::fs::read(p).unwrap()), sha(&d));
}

#[test]
fn not_enough_space_is_reported_clearly() {
    let d = data(10_000);
    let s = serve(map(&[("f", d.clone())]), Opts::default());
    let (_t, dd) = tmp();
    // the manifest claims an absurd size; the server's answer is smaller, so only the space check can fail
    let t = Target { url: format!("{}/f", s.base), size: 1 << 60, sha256: sha(&d) };
    let e = download(&t, &dd, &cfg()).unwrap_err();
    assert_eq!(e.kind, Kind::Space, "{e}");
    assert!(e.msg.contains("not enough free space"));
}

// ---------- fetch_release: compressed variant and fallback chain ----------

fn zst(d: &[u8]) -> Vec<u8> {
    zstd::stream::encode_all(d, 19).unwrap()
}

fn manifest(plain: &[u8], z: Option<(&[u8], &[u8])>) -> Manifest {
    // z = (compressed bytes as listed, raw the entry claims)
    let mut files = HashMap::new();
    let name = "tyrosecd-x86_64";
    files.insert(name.to_string(), FileInfo { sha256: sha(plain), size: plain.len() as u64, raw_sha256: None, raw_size: None });
    if let Some((c, raw)) = z {
        files.insert(format!("{name}.zst"), FileInfo { sha256: sha(c), size: c.len() as u64, raw_sha256: Some(sha(raw)), raw_size: Some(raw.len() as u64) });
    }
    Manifest { product: "tyrosecd-agent".into(), version: "0.9.20".into(), files, expires: u64::MAX, key_epoch: None }
}

fn paths(s: &Srv) -> Vec<String> {
    s.seen.lock().unwrap().iter().map(|x| x.0.clone()).collect()
}

fn big() -> Vec<u8> {
    // compressible, like a program
    (0..400_000u32).flat_map(|i| [(i % 251) as u8, (i / 7 % 13) as u8, 0, 0]).collect()
}

#[test]
fn compressed_variant_is_used_and_unpacked_in_the_agent() {
    let raw = big();
    let z = zst(&raw);
    assert!(z.len() < raw.len() / 3);
    let s = serve(map(&[("tyrosecd-x86_64", raw.clone()), ("tyrosecd-x86_64.zst", z.clone())]), Opts { range: true, ..Default::default() });
    let (_t, dd) = tmp();
    let m = manifest(&raw, Some((&z, &raw)));
    let got = fetch_release(&s.base, &m, "tyrosecd-x86_64", &dd, &cfg()).unwrap();
    assert_eq!(got, raw);
    assert_eq!(paths(&s), vec!["tyrosecd-x86_64.zst"], "plain file not touched");
    let st = crate::update::state_json(&dd).unwrap();
    assert_eq!(st["variant"], "zst");
}

/// Both rounds must deliver the signed original; the bad compressed file is requested only in the first round.
fn expect_plain_fallback(files: Vec<(&str, Vec<u8>)>, m: Manifest, raw: &[u8], opts: Opts) -> Vec<String> {
    let s = serve(map(&files), opts);
    let (_t, dd) = tmp();
    let got = fetch_release(&s.base, &m, "tyrosecd-x86_64", &dd, &cfg()).unwrap();
    assert_eq!(got, raw, "fallback to the plain file must give the signed original");
    let first = paths(&s);
    let again = fetch_release(&s.base, &m, "tyrosecd-x86_64", &dd, &cfg()).unwrap();
    assert_eq!(again, raw);
    let all = paths(&s);
    let n_z_first = first.iter().filter(|p| p.ends_with(".zst")).count();
    let n_z_all = all.iter().filter(|p| p.ends_with(".zst")).count();
    assert_eq!(n_z_first, n_z_all, "the bad compressed file is skipped in the second round: {all:?}");
    first
}

#[test]
fn compressed_missing_404_falls_back_to_plain() {
    let raw = big();
    let z = zst(&raw);
    let p = expect_plain_fallback(vec![("tyrosecd-x86_64", raw.clone())], manifest(&raw, Some((&z, &raw))), &raw, Opts { range: true, ..Default::default() });
    assert_eq!(p, vec!["tyrosecd-x86_64.zst", "tyrosecd-x86_64"]);
}

#[test]
fn compressed_corrupt_but_matching_hash_cannot_be_decoded_falls_back() {
    let raw = big();
    let junk = data(50_000); // listed with its true hash, but no zstd
    let m = manifest(&raw, Some((&junk, &raw)));
    expect_plain_fallback(vec![("tyrosecd-x86_64", raw.clone()), ("tyrosecd-x86_64.zst", junk)], m, &raw, Opts { range: true, ..Default::default() });
}

#[test]
fn compressed_with_wrong_hash_on_the_server_falls_back() {
    let raw = big();
    let z = zst(&raw);
    let mut z_bad = z.clone();
    let n = z_bad.len() / 2;
    z_bad[n] ^= 0x55;
    expect_plain_fallback(vec![("tyrosecd-x86_64", raw.clone()), ("tyrosecd-x86_64.zst", z_bad)], manifest(&raw, Some((&z, &raw))), &raw, Opts { range: true, ..Default::default() });
}

#[test]
fn compressed_truncated_on_the_server_falls_back_to_plain() {
    // the server always delivers a short file (no progress beyond the first bytes would be a loop): size differs from the manifest
    let raw = big();
    let z = zst(&raw);
    let short = z[..z.len() / 2].to_vec();
    expect_plain_fallback(vec![("tyrosecd-x86_64", raw.clone()), ("tyrosecd-x86_64.zst", short)], manifest(&raw, Some((&z, &raw))), &raw, Opts { range: true, ..Default::default() });
}

#[test]
fn compressed_that_unpacks_to_other_data_falls_back() {
    let raw = big();
    let mut other = raw.clone();
    other[1000] ^= 1;
    let z_other = zst(&other); // valid zstd, listed with its own hash, but the unpacked data is not the signed file
    let m = manifest(&raw, Some((&z_other, &raw)));
    expect_plain_fallback(vec![("tyrosecd-x86_64", raw.clone()), ("tyrosecd-x86_64.zst", z_other)], m, &raw, Opts { range: true, ..Default::default() });
}

#[test]
fn a_decompression_bomb_is_stopped_by_the_size_limit_and_falls_back() {
    let raw = big();
    let bomb = zst(&vec![0u8; 64 << 20]); // 64 MiB of zeros -> a few KiB
    assert!(bomb.len() < 10_000);
    // the entry claims the raw size of the signed file, the content is a bomb: unpacking must stop at raw_size + 1
    let m = manifest(&raw, Some((&bomb, &raw)));
    let p = expect_plain_fallback(vec![("tyrosecd-x86_64", raw.clone()), ("tyrosecd-x86_64.zst", bomb)], m, &raw, Opts { range: true, ..Default::default() });
    assert_eq!(p[0], "tyrosecd-x86_64.zst");
}

#[test]
fn an_inconsistent_compressed_entry_is_ignored() {
    let raw = big();
    let z = zst(&raw);
    let mut other = raw.clone();
    other[0] ^= 1;
    // claims to unpack to something else than the plain entry: never trusted, never requested
    let m = manifest(&raw, Some((&z, &other)));
    let s = serve(map(&[("tyrosecd-x86_64", raw.clone()), ("tyrosecd-x86_64.zst", z)]), Opts { range: true, ..Default::default() });
    let (_t, dd) = tmp();
    assert_eq!(fetch_release(&s.base, &m, "tyrosecd-x86_64", &dd, &cfg()).unwrap(), raw);
    assert_eq!(paths(&s), vec!["tyrosecd-x86_64"]);
}

#[test]
fn compressed_interrupted_with_progress_is_continued_next_round_not_replaced_by_plain() {
    let raw = big();
    let z = zst(&raw);
    let s = serve(map(&[("tyrosecd-x86_64", raw.clone()), ("tyrosecd-x86_64.zst", z.clone())]), Opts { range: true, cut_after: Some(z.len() / 3), cut_times: 100, ..Default::default() });
    let (_t, dd) = tmp();
    let m = manifest(&raw, Some((&z, &raw)));
    let mut c = cfg();
    c.connections = 2;
    let e = fetch_release(&s.base, &m, "tyrosecd-x86_64", &dd, &c).unwrap_err();
    assert!(made_progress(&e), "{e:#}");
    assert!(paths(&s).iter().all(|p| p.ends_with(".zst")), "no plain download while the compressed one makes progress");
    // a healthy server later: the rest arrives
    let s2 = serve(map(&[("tyrosecd-x86_64", raw.clone()), ("tyrosecd-x86_64.zst", z)]), Opts { range: true, ..Default::default() });
    assert_eq!(fetch_release(&s2.base, &m, "tyrosecd-x86_64", &dd, &cfg()).unwrap(), raw);
    assert_eq!(paths(&s2), vec!["tyrosecd-x86_64.zst"]);
}

#[test]
fn plain_only_manifest_works_like_before() {
    let raw = big();
    let s = serve(map(&[("tyrosecd-x86_64", raw.clone())]), Opts::default());
    let (_t, dd) = tmp();
    assert_eq!(fetch_release(&s.base, &manifest(&raw, None), "tyrosecd-x86_64", &dd, &cfg()).unwrap(), raw);
}

#[test]
fn a_failed_plain_download_leaves_the_state_for_the_inventory() {
    let raw = big();
    let s = serve(map(&[]), Opts::default());
    let (_t, dd) = tmp();
    let e = fetch_release(&s.base, &manifest(&raw, None), "tyrosecd-x86_64", &dd, &cfg()).unwrap_err();
    assert!(!crate::update::is_transient(&e));
    let st = crate::update::state_json(&dd).unwrap();
    assert_eq!((st["result"].as_str(), st["variant"].as_str()), (Some("failed"), Some("plain")));
    assert!(st["error"].as_str().unwrap().contains("404"));
    assert_eq!(st["tries"], 1);
}

#[test]
fn old_leftovers_in_the_download_folder_are_removed() {
    let raw = big();
    let s = serve(map(&[("tyrosecd-x86_64", raw.clone())]), Opts::default());
    let (_t, dd) = tmp();
    std::fs::create_dir_all(dl_dir(&dd)).unwrap();
    std::fs::write(dl_dir(&dd).join("deadbeefdeadbeef.part"), b"old").unwrap();
    fetch_release(&s.base, &manifest(&raw, None), "tyrosecd-x86_64", &dd, &cfg()).unwrap();
    assert!(!dl_dir(&dd).join("deadbeefdeadbeef.part").exists());
}
