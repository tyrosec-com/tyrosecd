//! Replay of access logs through the web attack patterns (0.9.13) – read only, no root, no network.
//!
//! Counts the `[attack:<kind>]` hits of the current patterns per kind, compares them with the patterns of agent 0.9.12
//! (path + whole query as one text) and prints sample lines for every difference. Meant for checking copies of real
//! access logs before a release (false positives of new patterns, false positives that disappear).
//!
//! ```text
//! cargo run --example weblog_replay -p tyrosd-source-weblog -- [--samples N] access.log [access.log.2.gz …]
//! ```
//! Files ending in `.gz` are read through `gzip -dc` (must be installed). Lines that are not combined/common format are
//! counted as unparsed.
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};

use tyrosd_source_weblog::{attack_pattern, attack_pattern_0912, parse_line};

#[derive(Default)]
struct Bucket {
    n: u64,
    samples: Vec<String>,
}

impl Bucket {
    fn add(&mut self, line: &str, max: usize) {
        self.n += 1;
        if self.samples.len() < max {
            self.samples.push(line.chars().take(300).collect());
        }
    }
}

fn open(path: &str) -> std::io::Result<Box<dyn Read>> {
    if path.ends_with(".gz") {
        let child = std::process::Command::new("gzip")
            .args(["-dc", "--", path])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .spawn()?;
        Ok(Box::new(child.stdout.ok_or_else(|| std::io::Error::other("gzip without output"))?))
    } else {
        Ok(Box::new(std::fs::File::open(path)?))
    }
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut samples = 5usize;
    if let Some(i) = args.iter().position(|a| a == "--samples") {
        samples = args.get(i + 1).and_then(|v| v.parse().ok()).unwrap_or(5);
        args.drain(i..(i + 2).min(args.len()));
    }
    if args.is_empty() {
        eprintln!("usage: weblog_replay [--samples N] <access.log> [<access.log.gz> …]");
        std::process::exit(2);
    }
    let (mut lines, mut unparsed) = (0u64, 0u64);
    let mut now: BTreeMap<String, Bucket> = BTreeMap::new();
    let mut before: BTreeMap<String, u64> = BTreeMap::new();
    let mut diff: BTreeMap<String, Bucket> = BTreeMap::new();
    for path in &args {
        let reader = match open(path) {
            Ok(r) => BufReader::new(r),
            Err(e) => {
                eprintln!("{path}: {e}");
                continue;
            }
        };
        for line in reader.split(b'\n') {
            let Ok(raw) = line else { break };
            let line = String::from_utf8_lossy(&raw);
            let line = line.trim_end();
            if line.is_empty() || line.len() > 16 * 1024 {
                continue;
            }
            lines += 1;
            let Some(r) = parse_line(line) else {
                unparsed += 1;
                continue;
            };
            let (new, old) = (attack_pattern(&r), attack_pattern_0912(&r));
            if let Some(k) = new {
                now.entry(k.to_string()).or_default().add(line, samples);
            }
            if let Some(k) = old {
                *before.entry(k.to_string()).or_default() += 1;
            }
            if new != old {
                let key = format!("{} → {}", old.unwrap_or("-"), new.unwrap_or("-"));
                diff.entry(key).or_default().add(line, samples);
            }
        }
    }
    println!("lines: {lines}, unparsed: {unparsed}");
    println!("\n[attack:*] per kind (current, 0.9.12 in brackets):");
    let kinds: std::collections::BTreeSet<&String> = now.keys().chain(before.keys()).collect();
    for k in kinds {
        let n = now.get(k).map(|b| b.n).unwrap_or(0);
        println!("  {k:<10} {n:>8}  ({})", before.get(k).copied().unwrap_or(0));
    }
    println!("\nsamples per kind (current):");
    for (k, b) in &now {
        println!("  [{k}]");
        for s in &b.samples {
            println!("    {s}");
        }
    }
    println!("\ndifferences 0.9.12 → current (\"-\" = no hit):");
    if diff.is_empty() {
        println!("  none");
    }
    for (k, b) in &diff {
        println!("  {k}: {}", b.n);
        for s in &b.samples {
            println!("    {s}");
        }
    }
}
