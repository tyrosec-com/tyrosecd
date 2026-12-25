// Embeds the compiled BPF object (agent/ebpf/build.sh -> agent/ebpf/obj/<arch>/tyrosd.bpf.o) for the TARGET architecture.
//
// Development builds without the object (no clang on the machine) embed an empty one: the agent builds and runs as before,
// the sensor helper reports `no_object` and nothing is loaded (fail-open).
//
// RELEASE builds must not do that quietly (review 19.12.): a release without the object would ship without sensors and
// nobody would notice. In the release profile a missing object is an ERROR with a clear message, and so is an object that
// does not match what build.sh wrote down: the hash of the file must be the one in obj/SHA256SUMS and the hash of the C
// sources must be the one in obj/BUILDINFO (a stale object from an older source state would be embedded silently
// otherwise). Without the `bpf` feature (the default build of the CLI: no sensors) nothing is embedded and nothing is
// checked. For a build WITH sensors: `cargo build --release -p tyrosd-cli --features ebpf` after `sh agent/ebpf/build.sh`.
// Development and tests in the release profile: Cargo feature `allow-no-object` of tyrosd-ebpf (turns the errors into
// warnings).
use std::path::{Path, PathBuf};

fn main() {
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../ebpf");
    let dir = root.join("obj").join(&arch);
    let src = dir.join("tyrosd.bpf.o");
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("tyrosd.bpf.o");
    println!("cargo:rerun-if-changed={}", src.display());
    println!("cargo:rerun-if-changed=../../ebpf/src");
    println!("cargo:rerun-if-changed=../../ebpf/obj/SHA256SUMS");
    println!("cargo:rerun-if-changed=../../ebpf/obj/BUILDINFO");
    println!("cargo:rerun-if-env-changed=PROFILE");
    let bpf = std::env::var_os("CARGO_FEATURE_BPF").is_some();
    let allow = std::env::var_os("CARGO_FEATURE_ALLOW_NO_OBJECT").is_some();
    let release = std::env::var("PROFILE").is_ok_and(|p| p == "release");
    let strict = bpf && release && !allow;
    let fail = |msg: String| -> ! {
        eprintln!(
            "\nerror: tyrosd-ebpf: {msg}\n\
             \x20 object: {}\n\
             \x20 build it first:  sh agent/ebpf/build.sh   (pinned clang, see agent/ebpf/README-release.txt)\n\
             \x20 or build WITHOUT sensors (the default):  cargo build --release -p tyrosd-cli\n\
             \x20 (development only: feature `allow-no-object` of tyrosd-ebpf)\n",
            src.display()
        );
        std::process::exit(1);
    };
    match std::fs::read(&src) {
        Ok(b) if !b.is_empty() => {
            if bpf {
                if let Some(problem) = stale(&root, &arch, &b) {
                    if strict {
                        fail(format!("the BPF object for {arch} is stale or not the one build.sh wrote down: {problem}"));
                    }
                    println!("cargo:warning=tyrosd-ebpf: {problem} (a release build would stop here)");
                }
            }
            std::fs::write(&out, b).unwrap()
        }
        _ => {
            if strict {
                fail(format!("release build without the BPF object for {arch}"));
            }
            println!("cargo:warning=tyrosd-ebpf: no BPF object for {arch} ({}), built without eBPF sensors", src.display());
            std::fs::write(&out, b"").unwrap();
        }
    }
}

/// `Some(problem)` when the object is not the one `build.sh` wrote down (hash in SHA256SUMS) or was built from other sources
/// than the ones in the tree (hash in BUILDINFO); a missing record counts as a problem.
fn stale(root: &Path, arch: &str, obj: &[u8]) -> Option<String> {
    let want = format!("{arch}/tyrosd.bpf.o");
    let sums = std::fs::read_to_string(root.join("obj/SHA256SUMS")).unwrap_or_default();
    let listed = sums.lines().filter_map(|l| l.split_once(char::is_whitespace)).find(|(_, f)| f.trim().trim_start_matches('*') == want).map(|(h, _)| h.to_string());
    let have = hex(&sha256(obj));
    match listed {
        None => return Some(format!("no entry for {want} in obj/SHA256SUMS")),
        Some(h) if h != have => return Some(format!("hash of the object {have} differs from obj/SHA256SUMS ({h})")),
        _ => {}
    }
    let info = std::fs::read_to_string(root.join("obj/BUILDINFO")).unwrap_or_default();
    let recorded = info.lines().find_map(|l| l.strip_prefix("sources ")).map(|x| x.trim().to_string());
    // the same bytes as `cat src/*.c src/*.h` in build.sh (names in byte order)
    let mut all = Vec::new();
    for ext in ["c", "h"] {
        let mut names: Vec<PathBuf> = std::fs::read_dir(root.join("src")).ok()?.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == ext)).collect();
        names.sort();
        for n in names {
            all.extend(std::fs::read(n).ok()?);
        }
    }
    let now = hex(&sha256(&all));
    match recorded {
        None => Some("no `sources` line in obj/BUILDINFO".into()),
        Some(r) if r != now => Some(format!("the C sources changed since the object was built (sources {now}, BUILDINFO {r})")),
        _ => None,
    }
}

fn hex(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// SHA-256 (FIPS 180-4). A build script has no dependencies of its own here, and 40 lines are cheaper than one more crate
/// in the supply chain of a security agent.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7,
        0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
        0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
        0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut m = data.to_vec();
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    m.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for c in m.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([c[4 * i], c[4 * i + 1], c[4 * i + 2], c[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let mj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(mj);
            v = [t1.wrapping_add(t2), v[0], v[1], v[2], v[3].wrapping_add(t1), v[4], v[5], v[6]];
        }
        for i in 0..8 {
            h[i] = h[i].wrapping_add(v[i]);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}
