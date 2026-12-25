// Embeds the compiled BPF object of the TARGET architecture (bpf/obj/<arch>/tls.bpf.o, made by bpf/build.sh) and its SHA-256.
//
// Without the `bpf` feature nothing is embedded or checked. With it:
//  - a RELEASE build needs the object, and its SHA-256 must be the one RECORDED in the checked-in list `bpf/SHA256SUMS` (one line per
//    architecture, written by `sh bpf/build.sh --record` with the pinned clang and checked in together with the source change). A missing
//    object, an object that is not the recorded one (older, newer, built elsewhere) and a missing list stop the build. There is no
//    override in a release.
//  - a development build (any other profile) embeds what it finds; a deviation from the recorded hash is a warning, a missing object
//    leaves the kernel side out (the helper then reports `no_object`, fail-open). `TYROSD_TLS_ALLOW_UNRECORDED_OBJECT` silences the
//    warning there (a development object under test).
use sha2::{Digest, Sha256};
use std::path::PathBuf;

/// the recorded hash for `obj/<dir>/tls.bpf.o` from the checked-in list
fn recorded(list: &str, dir: &str) -> Option<String> {
    let want = format!("obj/{dir}/tls.bpf.o");
    list.lines().find_map(|l| {
        let mut w = l.split_whitespace();
        let (h, f) = (w.next()?, w.next()?);
        (f == want && h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())).then(|| h.to_ascii_lowercase())
    })
}

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let dir = match arch.as_str() {
        "x86_64" => "x86",
        "aarch64" => "arm64",
        other => other,
    };
    let src = manifest.join("bpf/obj").join(dir).join("tls.bpf.o");
    let list = manifest.join("bpf/SHA256SUMS");
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    for p in [&src, &list] {
        println!("cargo:rerun-if-changed={}", p.display());
    }
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=PROFILE");
    println!("cargo:rerun-if-env-changed=TYROSD_TLS_ALLOW_UNRECORDED_OBJECT");
    if std::env::var_os("CARGO_FEATURE_BPF").is_none() {
        std::fs::write(out.join("tls.bpf.o"), b"").unwrap();
        println!("cargo:rustc-env=TYROSD_TLS_BPF_SHA256=none");
        return;
    }
    let release = std::env::var("PROFILE").is_ok_and(|p| p == "release");
    let bytes = std::fs::read(&src).ok().filter(|b| !b.is_empty());
    let Some(bytes) = bytes else {
        if release {
            eprintln!(
                "\nerror: tyrosd-tls: release build without the BPF object for {arch}\n  expected: {}\n  build it first: sh agent/crates/tls/bpf/build.sh\n  or build without the kernel side on purpose: leave out the feature `tls-bpf`\n",
                src.display()
            );
            std::process::exit(1);
        }
        println!("cargo:warning=tyrosd-tls: no BPF object for {arch}, built without the kernel side");
        std::fs::write(out.join("tls.bpf.o"), b"").unwrap();
        println!("cargo:rustc-env=TYROSD_TLS_BPF_SHA256=none");
        return;
    };
    let hex: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    let rec = std::fs::read_to_string(&list).ok().and_then(|l| recorded(&l, dir));
    match rec {
        Some(want) if want == hex => {}
        Some(want) => {
            if release {
                eprintln!("\nerror: tyrosd-tls: the BPF object for {arch} is not the recorded one\n  recorded (bpf/SHA256SUMS): {want}\n  found:                     {hex}\n  rebuild with the pinned compiler: sh agent/crates/tls/bpf/build.sh (after a deliberate change: --record, and check the list in)\n");
                std::process::exit(1);
            }
            if std::env::var_os("TYROSD_TLS_ALLOW_UNRECORDED_OBJECT").is_none() {
                println!("cargo:warning=tyrosd-tls: the BPF object for {arch} is not the recorded one (a release build would stop here)");
            }
        }
        None => {
            if release {
                eprintln!("\nerror: tyrosd-tls: no recorded hash for the BPF object of {arch} in {}\n  record it: sh agent/crates/tls/bpf/build.sh --record\n", list.display());
                std::process::exit(1);
            }
            if std::env::var_os("TYROSD_TLS_ALLOW_UNRECORDED_OBJECT").is_none() {
                println!("cargo:warning=tyrosd-tls: no recorded hash for the BPF object of {arch} (a release build would stop here)");
            }
        }
    }
    std::fs::write(out.join("tls.bpf.o"), &bytes).unwrap();
    println!("cargo:rustc-env=TYROSD_TLS_BPF_SHA256={hex}");
}
