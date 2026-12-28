//! Detect paths inside container roots (systemd-nspawn, LXC/LXD/Incus, Docker and Podman writable layer).
//! Rules and detections then evaluate the path *inside* the container – the same exceptions (logs, databases)
//! and the same protection rules (web folders, /etc) as on the host.

/// (root prefix without trailing slash, label) – label e.g. "app" or "docker:3f2a9c1b7d4e"
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerPath<'a> {
    pub root: &'a str,
    pub label: String,
    /// Path inside the container, starts with "/"
    pub rel: &'a str,
}

/// Known container roots: (prefix, number of name components, suffix after the name)
const ROOTS: &[(&str, &str, &str)] = &[
    ("/var/lib/machines/", "", ""),
    ("/var/lib/lxc/", "", "/rootfs"),
    ("/var/lib/lxd/containers/", "", "/rootfs"),
    ("/var/snap/lxd/common/lxd/containers/", "", "/rootfs"),
    ("/var/lib/incus/containers/", "", "/rootfs"),
    ("/var/lib/docker/overlay2/", "docker", "/diff"),
    ("/var/lib/containers/storage/overlay/", "podman", "/diff"),
];

pub fn container_path(path: &str) -> Option<ContainerPath<'_>> {
    for (prefix, kind, suffix) in ROOTS {
        let Some(rest) = path.strip_prefix(prefix) else { continue };
        let (name, after) = rest.split_once('/').unwrap_or((rest, ""));
        if name.is_empty() || name.starts_with('.') {
            return None;
        }
        let tail = format!("/{after}");
        let rel_start = if suffix.is_empty() {
            prefix.len() + name.len()
        } else {
            // name followed by /rootfs or /diff – otherwise it is not a filesystem of the container
            if !tail.starts_with(&format!("{suffix}/")) && tail != *suffix {
                return None;
            }
            prefix.len() + name.len() + suffix.len()
        };
        let rel = if rel_start >= path.len() { "/" } else { &path[rel_start..] };
        let label = if kind.is_empty() { name.to_string() } else { format!("{kind}:{}", name.chars().take(12).collect::<String>()) };
        return Some(ContainerPath { root: &path[..rel_start], label, rel });
    }
    None
}

/// Path at which rules are evaluated (for a container the path inside it, otherwise unchanged)
pub fn effective(path: &str) -> &str {
    container_path(path).map(|c| c.rel).unwrap_or(path)
}

/// Image layers younger than this count as "new" (pull/build still unpacking). Longer than a big pull needs; short enough
/// that a later manipulation of an old layer is never covered.
pub const NEW_LAYER_SECS: u64 = 30 * 60;

/// Pure decision: an overlay *image* layer whose directory was born less than `NEW_LAYER_SECS` ago. A writable container
/// layer is never "new" (processes inside a fresh container can replace libraries there – that stays a finding), and an
/// unknown birth time means no (fail closed: the finding stays critical).
pub fn new_layer_decision(birth_age_secs: Option<u64>, container_layer: bool) -> bool {
    !container_layer && birth_age_secs.is_some_and(|a| a < NEW_LAYER_SECS)
}

/// Layer directory (`.../overlay2/<id>`) of a Docker/Podman overlay path; `None` for every other container type.
pub fn overlay_layer_dir<'a>(c: &ContainerPath<'a>) -> Option<&'a str> {
    if !(c.label.starts_with("docker:") || c.label.starts_with("podman:")) {
        return None;
    }
    c.root.strip_suffix("/diff")
}

/// Is the writable layer of a container (not an image layer)? Docker creates `<id>-init` next to every container layer;
/// a mounted container layer (Docker/Podman) has a `merged` directory.
fn is_container_layer(dir: &str) -> bool {
    let d = std::path::Path::new(dir);
    d.join("merged").exists() || std::path::PathBuf::from(format!("{dir}-init")).exists()
}

/// Birth time of a directory in seconds ago (statx); `None` where the file system or kernel does not report it.
/// Raw `statx` syscall: the static musl build of the agent does not reach `statx` through `std::fs::Metadata::created()`
/// (it calls plain `stat` there, which has no birth time) - so `layer_new` would never be set in the released binary.
fn birth_age_secs(dir: &str) -> Option<u64> {
    let c = std::ffi::CString::new(dir).ok()?;
    // SAFETY: `statx` writes into the zeroed struct we own; the path is a valid NUL-terminated string.
    let mut sx: libc::statx = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::syscall(libc::SYS_statx, libc::AT_FDCWD, c.as_ptr(), libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT, libc::STATX_BTIME, &mut sx as *mut libc::statx) };
    let born = if rc == 0 && sx.stx_mask & libc::STATX_BTIME != 0 && sx.stx_btime.tv_sec > 0 {
        sx.stx_btime.tv_sec as u64
    } else {
        // kernel without statx or file system without birth time: whatever std knows (glibc builds), else unknown
        let created = std::fs::metadata(dir).ok()?.created().ok()?;
        created.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs()
    };
    // a birth time in the future (clock jump) is not trustworthy
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs().checked_sub(born)
}

/// Is this path in a freshly created Docker/Podman image layer (new layer ID after pull/build)? Note `layer_new` on the file
/// event; the central server then reports `container_layer_new` (info) instead of `binary_changed`.
pub fn in_new_image_layer(path: &str) -> bool {
    in_new_image_layer_with(path, birth_age_secs, is_container_layer)
}

fn in_new_image_layer_with(path: &str, birth: impl Fn(&str) -> Option<u64>, container_layer: impl Fn(&str) -> bool) -> bool {
    let Some(c) = container_path(path) else { return false };
    let Some(dir) = overlay_layer_dir(&c) else { return false };
    new_layer_decision(birth(dir), container_layer(dir))
}

#[cfg(test)]
mod tests {
    /// a non-ASCII layer name must not panic (byte slicing; purple-team review 2026-12-02)
    #[test]
    fn non_ascii_layer_name() {
        let c = container_path("/var/lib/docker/overlay2/コンテナ名前テスト/diff/etc/passwd").unwrap();
        assert_eq!((c.label.as_str(), c.rel), ("docker:コンテナ名前テスト", "/etc/passwd"));
        let c = container_path("/var/lib/docker/overlay2/abcdefghijk名前/diff/x").unwrap();
        assert_eq!(c.label, "docker:abcdefghijk名");
    }

    use super::*;

    #[test]
    fn roots() {
        let c = container_path("/var/lib/machines/app/var/www/shop/index.php").unwrap();
        assert_eq!((c.root, c.label.as_str(), c.rel), ("/var/lib/machines/app", "app", "/var/www/shop/index.php"));
        let d = container_path("/var/lib/docker/overlay2/3f2a9c1b7d4e5f60718293a4b5c6d7e8/diff/var/www/html/x.php").unwrap();
        assert_eq!((d.label.as_str(), d.rel), ("docker:3f2a9c1b7d4e", "/var/www/html/x.php"));
        assert!(container_path("/var/lib/docker/overlay2/3f2a9c1b7d4e/merged/etc/passwd").is_none()); // only the writable layer
        assert_eq!(container_path("/var/lib/lxc/web1/rootfs/etc/passwd").unwrap().rel, "/etc/passwd");
        assert!(container_path("/var/lib/lxc/web1/config").is_none());
        assert!(container_path("/var/www/shop/index.php").is_none());
        assert_eq!(effective("/var/lib/machines/app/etc/shadow"), "/etc/shadow");
    }
    #[test]
    fn new_layer_decision_rules() {
        assert!(new_layer_decision(Some(5), false));
        assert!(new_layer_decision(Some(NEW_LAYER_SECS - 1), false));
        assert!(!new_layer_decision(Some(NEW_LAYER_SECS), false), "old layer");
        assert!(!new_layer_decision(Some(3 * 86400), false), "existing layer = manipulation stays critical");
        assert!(!new_layer_decision(None, false), "no birth time: fail closed");
        assert!(!new_layer_decision(Some(5), true), "writable container layer");
    }

    #[test]
    fn overlay_layer_dir_only_docker_podman() {
        let c = container_path("/var/lib/docker/overlay2/5b80aa/diff/usr/lib/x86_64-linux-gnu/libLLVM.so.20.1").unwrap();
        assert_eq!(overlay_layer_dir(&c), Some("/var/lib/docker/overlay2/5b80aa"));
        let c = container_path("/var/lib/containers/storage/overlay/abc/diff/usr/lib/x.so").unwrap();
        assert_eq!(overlay_layer_dir(&c), Some("/var/lib/containers/storage/overlay/abc"));
        let c = container_path("/var/lib/lxc/web1/rootfs/usr/lib/x.so").unwrap();
        assert_eq!(overlay_layer_dir(&c), None);
        let c = container_path("/var/lib/machines/app/usr/lib/x.so").unwrap();
        assert_eq!(overlay_layer_dir(&c), None);
    }

    /// real statx on a directory we just created: a young birth time (fails on file systems without birth time, e.g. some tmpfs/9p: then None)
    #[test]
    fn birth_age_of_a_fresh_directory() {
        let d = std::env::temp_dir().join(format!("tyrosd-birth-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        match birth_age_secs(d.to_str().unwrap()) {
            Some(a) => assert!(a < 120, "fresh directory is {a} s old"),
            None => eprintln!("no birth time on this file system (fail closed)"),
        }
        assert_eq!(birth_age_secs("/nonexistent/tyrosd-birth"), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn in_new_image_layer_on_disk() {
        // not a container path / path trick (similar prefix) → never new
        assert!(!in_new_image_layer("/usr/lib/libc.so.6"));
        assert!(!in_new_image_layer("/var/lib/docker/overlay2x/abc/diff/usr/lib/x.so"));
        assert!(!in_new_image_layer("/var/lib/docker/overlay2/abc/merged/usr/lib/x.so"));
        assert!(!in_new_image_layer("/var/lib/docker/overlay2/../../../tmp/diff/usr/lib/x.so"));
        // layer dir does not exist (no birth time) → fail closed
        assert!(!in_new_image_layer("/var/lib/docker/overlay2/doesnotexist0000/diff/usr/lib/x.so"));
    }

    #[test]
    fn in_new_image_layer_with_stat() {
        let p = "/var/lib/docker/overlay2/5b80aa/diff/usr/lib/x86_64-linux-gnu/libLLVM.so.20.1";
        assert!(in_new_image_layer_with(p, |d| { assert_eq!(d, "/var/lib/docker/overlay2/5b80aa"); Some(60) }, |_| false), "case M14: new layer");
        assert!(!in_new_image_layer_with(p, |_| Some(86400 * 30), |_| false), "old layer: manipulation");
        assert!(!in_new_image_layer_with(p, |_| Some(60), |_| true), "new container layer: process inside");
        assert!(!in_new_image_layer_with("/var/lib/lxc/a/rootfs/usr/lib/x.so", |_| Some(1), |_| false));
    }

    #[test]
    fn real_stat_helpers() {
        let d = std::env::temp_dir().join(format!("tyrosd-layer-{}", std::process::id()));
        std::fs::create_dir_all(d.join("diff")).unwrap();
        let ds = d.to_str().unwrap();
        // birth time is None on file systems without statx birth time – then fail closed; otherwise young
        if let Some(a) = birth_age_secs(ds) {
            assert!(a < 60);
        }
        assert!(!is_container_layer(ds));
        std::fs::create_dir_all(d.join("merged")).unwrap();
        assert!(is_container_layer(ds));
        std::fs::remove_dir(d.join("merged")).unwrap();
        std::fs::create_dir_all(format!("{ds}-init")).unwrap();
        assert!(is_container_layer(ds));
        std::fs::remove_dir_all(format!("{ds}-init")).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }
}
