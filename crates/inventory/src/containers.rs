//! Detect containers and inventory them with their own packages (plan "peak", B):
//! systemd-nspawn, Docker, Podman, LXC/Incus, Kubernetes. Detection via the root of the processes
//! (`/proc/<pid>/root` with a different device/inode than `/`), file access through that path.
use serde::Serialize;
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;

use crate::software::{self, Package};
use tyrosd_check::rootfs::{self, FsRoot};

/// Maximum length of container names and hostnames sent to the server
pub const NAME_MAX: usize = 64;

#[derive(Serialize, Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Container {
    pub id: String,
    pub name: String,
    /// nspawn | docker | podman | lxc | kubernetes | container
    pub kind: String,
    /// running | stopped
    pub state: String,
    pub os: String,
    pub ecosystem: String,
    /// `ID` and `VERSION_ID` from the container's os-release (end of support of the base image)
    pub os_id: String,
    pub os_version: String,
    pub packages: usize,
    /// Docker: ID of the writable layer (overlay2/<upper>/diff), so the server can map file events to the name
    pub upper: String,
    /// 0.9.21: the image the container was started from (Docker): name, tag, creation time of the image. Absent: not Docker, unreadable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_ref: Option<ImageRef>,
}

/// Image of a container: `ref` without tag and without credentials (at most 200 characters), `tag` (or `sha256:` + 12 characters when the
/// container was started by digest), `created` = creation time of the image (RFC 3339 as Docker writes it; empty when unknown)
#[derive(Serialize, Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ImageRef {
    #[serde(rename = "ref")]
    pub name: String,
    pub tag: String,
    pub created: String,
}

/// `Config.Image` of a container (`registry:5000/team/app:1.2`, `nginx`, `app@sha256:...`) -> (ref, tag). A `user:password@` in front of
/// the host (never normal, but seen) is cut off.
pub fn split_image(img: &str) -> Option<(String, String)> {
    let img = img.trim();
    if img.is_empty() || img.len() > 400 || img.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    // credentials: `user:pw@host/...` (an `@` before the first `/`, not a digest `name@sha256:`)
    let img = match (img.find('@'), img.find('/')) {
        (Some(a), Some(s)) if a < s => &img[a + 1..],
        _ => img,
    };
    if let Some((n, d)) = img.split_once('@') {
        return Some((n.chars().take(200).collect(), d.chars().take(19).collect()));
    }
    // the tag is after the last `:` that comes after the last `/` (a port is before it)
    let slash = img.rfind('/').map(|i| i + 1).unwrap_or(0);
    match img[slash..].rfind(':') {
        Some(i) => Some((img[..slash + i].chars().take(200).collect(), img[slash + i + 1..].chars().take(128).collect())),
        None => Some((img.chars().take(200).collect(), "latest".into())),
    }
}

/// Docker: (name, ID of the writable layer) for the full container ID
fn docker_meta(full_id: &str) -> (String, String, Option<ImageRef>) {
    let cfg = std::fs::read_to_string(format!("/var/lib/docker/containers/{full_id}/config.v2.json")).ok().and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok());
    let name = cfg.as_ref().and_then(|v| v["Name"].as_str().map(|n| n.trim_start_matches('/').to_string())).unwrap_or_default();
    // 0.9.21: image name and tag from the container configuration, the image's creation time from the image store (both only read)
    let image_ref = cfg.as_ref().and_then(|v| {
        let (n, t) = split_image(v["Config"]["Image"].as_str()?)?;
        let id = v["Image"].as_str().unwrap_or("").trim_start_matches("sha256:").to_string();
        let created = (id.len() == 64 && id.chars().all(|c| c.is_ascii_hexdigit()))
            .then(|| std::fs::read_to_string(format!("/var/lib/docker/image/overlay2/imagedb/content/sha256/{id}")).ok())
            .flatten()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .and_then(|j| j["created"].as_str().map(|c| c.chars().take(40).collect::<String>()))
            .unwrap_or_default();
        Some(ImageRef { name: n, tag: t, created })
    });
    let upper = std::fs::read_to_string(format!("/var/lib/docker/image/overlay2/layerdb/mounts/{full_id}/mount-id")).map(|s| s.trim().chars().take(12).collect()).unwrap_or_default();
    (name, upper, image_ref)
}

fn full_docker_id(cgroup: &str) -> Option<String> {
    cgroup.split(['-', '/', '.']).find(|x| x.len() == 64 && x.chars().all(|c| c.is_ascii_hexdigit())).map(str::to_string)
}

pub const MAX: usize = 50;

/// Kind and name from the cgroup of a process
pub fn classify(cgroup: &str) -> (String, String) {
    let c = cgroup.lines().map(|l| l.rsplit(':').next().unwrap_or("")).collect::<Vec<_>>().join("\n");
    let after = |pat: &str| c.find(pat).map(|i| c[i + pat.len()..].split(['/', '.', '\n']).next().unwrap_or("").to_string());
    if let Some(n) = after("systemd-nspawn@").or_else(|| after("machine-").filter(|n| !n.is_empty())) {
        return ("nspawn".into(), n.replace("\\x2d", "-"));
    }
    if let Some(id) = after("docker-").or_else(|| after("/docker/")) {
        return ("docker".into(), id.chars().take(12).collect());
    }
    if let Some(id) = after("libpod-") {
        return ("podman".into(), id.chars().take(12).collect());
    }
    if let Some(n) = after("lxc.payload.").or_else(|| after("/lxc/")) {
        return ("lxc".into(), n);
    }
    if c.contains("kubepods") {
        return ("kubernetes".into(), String::new());
    }
    ("container".into(), String::new())
}

fn hostname_in(fs: &FsRoot) -> String {
    fs.read_string("/etc/hostname", 4096).map(|s| rootfs::cap_name(&s, NAME_MAX)).unwrap_or_default()
}

fn pretty_os(fs: &FsRoot) -> String {
    let s = fs.read_string("/etc/os-release", rootfs::SMALL).or_else(|| fs.read_string("/usr/lib/os-release", rootfs::SMALL)).unwrap_or_default();
    s.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).map(|v| rootfs::cap_name(v.trim_matches('"'), 128)).unwrap_or_default()
}

/// Packages of a container with location "container:<name>" (also WordPress/Composer/npm in its webroots)
fn inspect(fs: &FsRoot, name: &str) -> (String, String, Vec<Package>) {
    let eco = software::ecosystem_of(software::os_release_in(fs));
    let loc = format!("container:{name}");
    let mut pk: Vec<Package> = software::packages_in(fs, &eco).into_iter().map(|mut p| {
        p.location = loc.clone();
        p
    }).collect();
    let webroots = tyrosd_check::default_webroots_in(fs);
    for mut p in software::wordpress_in(fs, &webroots).into_iter().chain(software::lockfiles_in(fs, &webroots)) {
        p.location = format!("{loc}:{}", p.location);
        pk.push(p);
    }
    (pretty_os(fs), eco, pk)
}

/// Running containers (via /proc) and stopped nspawn machines → (container, its packages)
pub fn detect() -> (Vec<Container>, Vec<Package>) {
    detect_at("/proc", "/var/lib/machines")
}

/// 0.9.21 RC3 (M39): outcome of the last `detect`: every container root found was refused by the kernel or the sandbox (an empty list would otherwise
/// look like "no containers"): `sandbox_denied`; else empty
static DENIED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn state() -> &'static str {
    if DENIED.load(std::sync::atomic::Ordering::Relaxed) {
        "sandbox_denied"
    } else {
        ""
    }
}

pub fn detect_at(proc_dir: &str, machines: &str) -> (Vec<Container>, Vec<Package>) {
    let host = std::fs::metadata("/").map(|m| (m.dev(), m.ino())).unwrap_or((0, 0));
    // one process per root (the one with the lowest PID)
    let mut roots: BTreeMap<(u64, u64), u32> = BTreeMap::new();
    if let Ok(rd) = std::fs::read_dir(proc_dir) {
        for e in rd.flatten() {
            let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else { continue };
            let Ok(m) = std::fs::metadata(format!("{proc_dir}/{pid}/root/")) else { continue };
            let k = (m.dev(), m.ino());
            if k == host {
                continue;
            }
            roots.entry(k).and_modify(|p| *p = (*p).min(pid)).or_insert(pid);
        }
    }
    let mut out = Vec::new();
    let mut pkgs = Vec::new();
    let mut seen_names = std::collections::HashSet::new();
    let (mut tried, mut refused) = (0u32, 0u32);
    for (_, pid) in roots.into_iter().take(MAX) {
        let root = format!("{proc_dir}/{pid}/root");
        // Container files only via openat2 relative to the root; without openat2
        // (kernel < 5.6) the container is not inventoried rather than read unsafely
        tried += 1;
        let Ok(fs) = FsRoot::contained(&root) else {
            refused += 1;
            continue;
        };
        let cg = std::fs::read_to_string(format!("{proc_dir}/{pid}/cgroup")).unwrap_or_default();
        let (kind, mut name) = classify(&cg);
        let mut upper = String::new();
        let mut image_ref = None;
        if kind == "docker" {
            if let Some(full) = full_docker_id(&cg) {
                let (n, u, im) = docker_meta(&full);
                if !n.is_empty() {
                    name = n;
                }
                upper = u;
                image_ref = im;
            }
        }
        if name.is_empty() {
            name = hostname_in(&fs);
        }
        name = rootfs::cap_name(&name, NAME_MAX);
        if name.is_empty() {
            name = format!("pid-{pid}");
        }
        let (os, eco, pk) = inspect(&fs, &name);
        if (os.is_empty() || kind == "container") && pk.is_empty() {
            continue; // sandboxes without own package management (Snap/Ubuntu Core, browser sandbox, systemd): no container
        }
        seen_names.insert(name.clone());
        let (os_id, os_version) = software::os_release_in(&fs);
        out.push(Container { id: name.clone(), name: name.clone(), kind, state: "running".into(), os, ecosystem: eco, os_id, os_version, packages: pk.len(), upper, image_ref });
        pkgs.extend(pk);
    }
    DENIED.store(tried > 0 && refused == tried, std::sync::atomic::Ordering::Relaxed);
    // stopped nspawn machines
    if let Ok(rd) = std::fs::read_dir(machines) {
        for e in rd.flatten().take(MAX) {
            let name = rootfs::cap_name(&e.file_name().to_string_lossy(), NAME_MAX);
            let root = e.path().to_string_lossy().to_string();
            if seen_names.contains(&name) || name.is_empty() || name.starts_with('.') || out.len() >= MAX {
                continue;
            }
            let Ok(fs) = FsRoot::contained(&root) else { continue };
            if !fs.is_dir("/etc") {
                continue;
            }
            let (os, eco, pk) = inspect(&fs, &name);
            let (os_id, os_version) = software::os_release_in(&fs);
            out.push(Container { id: name.clone(), name, kind: "nspawn".into(), state: "stopped".into(), os, ecosystem: eco, os_id, os_version, packages: pk.len(), upper: String::new(), image_ref: None });
            pkgs.extend(pk);
        }
    }
    (out, pkgs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_kinds() {
        assert_eq!(classify("0::/machine.slice/systemd-nspawn@app.service/payload"), ("nspawn".into(), "app".into()));
        assert_eq!(classify("0::/system.slice/docker-3f2a9c1b7d4e5f60718293a4b5c6d7e8.scope"), ("docker".into(), "3f2a9c1b7d4e".into()));
        assert_eq!(classify("0::/machine.slice/libpod-abcdef0123456789.scope/container"), ("podman".into(), "abcdef012345".into()));
        assert_eq!(classify("0::/lxc.payload.web1/init.scope"), ("lxc".into(), "web1".into()));
        assert_eq!(classify("0::/kubepods.slice/kubepods-burstable.slice/x"), ("kubernetes".into(), String::new()));
    }

    #[test]
    fn stopped_machine_with_own_packages() {
        let base = std::env::temp_dir().join(format!("ct-{}", std::process::id()));
        let m = base.join("machines/app");
        std::fs::create_dir_all(m.join("etc")).unwrap();
        std::fs::create_dir_all(m.join("var/lib/dpkg")).unwrap();
        std::fs::write(m.join("etc/os-release"), "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n").unwrap();
        std::fs::write(m.join("var/lib/dpkg/status"), "Package: openssl\nStatus: install ok installed\nVersion: 3.0.11-1~deb12u2\n\n").unwrap();
        let empty = base.join("proc");
        std::fs::create_dir_all(&empty).unwrap();
        let (c, p) = detect_at(empty.to_str().unwrap(), base.join("machines").to_str().unwrap());
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].name.as_str(), c[0].state.as_str(), c[0].ecosystem.as_str(), c[0].packages), ("app", "stopped", "Debian:12", 1));
        assert_eq!((p[0].name.as_str(), p[0].location.as_str(), p[0].ecosystem.as_str()), ("openssl", "container:app", "Debian:12"));
        std::fs::remove_dir_all(&base).ok();
    }

    /// Hostile root: symlinks to host files and devices, overlong names
    #[test]
    fn hostile_root_is_read_safely() {
        if !FsRoot::openat2_supported() {
            eprintln!("openat2 not available – test skipped");
            return;
        }
        use std::os::unix::fs::symlink;
        let base = tempfile::tempdir().unwrap();
        let long = "m".repeat(200);
        let m = base.path().join("machines").join(&long);
        std::fs::create_dir_all(m.join("etc")).unwrap();
        std::fs::create_dir_all(m.join("var/lib/dpkg")).unwrap();
        let host_os = base.path().join("host-os-release");
        std::fs::write(&host_os, "ID=hostos\nVERSION_ID=\"1\"\nPRETTY_NAME=\"HOST\"\n").unwrap();
        symlink(&host_os, m.join("etc/os-release")).unwrap();
        symlink("/dev/zero", m.join("var/lib/dpkg/status")).unwrap();
        let empty = base.path().join("proc");
        std::fs::create_dir_all(&empty).unwrap();
        let (c, p) = detect_at(empty.to_str().unwrap(), base.path().join("machines").to_str().unwrap());
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].name.chars().count(), NAME_MAX);
        assert_eq!((c[0].os.as_str(), c[0].os_id.as_str(), c[0].packages), ("", "", 0), "no host file, no device read");
        assert!(p.is_empty());
        // Hostname from a container root: truncated, without control characters
        std::fs::write(m.join("etc/hostname"), format!("{}\n\u{1b}x", "h".repeat(100))).unwrap();
        let fs = FsRoot::contained(&m.to_string_lossy()).unwrap();
        assert_eq!(hostname_in(&fs), "h".repeat(NAME_MAX));
    }
}

#[cfg(test)]
mod image_ref_tests {
    use super::*;

    #[test]
    fn image_names_split_into_ref_and_tag() {
        assert_eq!(split_image("nginx:1.18"), Some(("nginx".into(), "1.18".into())));
        assert_eq!(split_image("nginx"), Some(("nginx".into(), "latest".into())));
        assert_eq!(split_image("registry.example:5000/team/app:2.4.1"), Some(("registry.example:5000/team/app".into(), "2.4.1".into())));
        assert_eq!(split_image("registry.example:5000/team/app"), Some(("registry.example:5000/team/app".into(), "latest".into())));
        assert_eq!(split_image("app@sha256:0123456789abcdef0123456789abcdef"), Some(("app".into(), "sha256:0123456789ab".into())));
        // credentials in front of the host are cut off
        assert_eq!(split_image("user:secret@registry.example/team/app:1"), Some(("registry.example/team/app".into(), "1".into())));
        assert_eq!(split_image(""), None);
        assert_eq!(split_image("a b"), None);
        assert_eq!(split_image(&"a".repeat(500)), None);
        assert!(!format!("{:?}", split_image("user:secret@h/x:1")).contains("secret"));
    }
}
