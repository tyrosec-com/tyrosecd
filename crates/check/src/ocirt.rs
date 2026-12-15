//! Plan B6 / T4: Podman, CRI-O and containerd (K3s pods) checked like Docker – **files only**.
//!
//! Source: the OCI runtime configuration of every running container (`config.json` of the bundle, standardised by the OCI
//! runtime spec). No `podman`/`crictl` call, no connection to a runtime socket (only `lstat`), no libpod database.
//! Locations (rootful Podman/CRI-O `/run/containers/storage/overlay-containers/<id>/userdata/`, rootless Podman
//! `/run/user/<uid>/containers/overlay-containers/<id>/userdata/`, containerd/K3s
//! `…/io.containerd.runtime.v2.task/<namespace>/<id>/`); the Docker namespace `moby` is skipped (`docker.rs` covers it).
//!
//! Severity by origin (noise!): rootful = like Docker; **rootless** Podman = low (container root is a normal user);
//! Kubernetes system pods (CNI, kube-proxy, CSI …) = information, bundled; toolbox/distrobox style containers = information.
//! Limits: ≤ 500 bundles per root, ≤ 200 user folders, 1 MiB per file, 300 ms in total; FIFO/device/symlink = skipped.
//!
//! Also here: container engine configuration (`containers.conf`, `registries.conf`, Quadlet `*.container`) – only
//! information/low, never an alert – and the control sockets of CRI-O and K3s' containerd (mode only; Docker, Podman and
//! system containerd are judged by `protect::docker_socket`).

use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::docker::Risk;
use crate::{Category, Ctx, Severity};

const MAX_BUNDLES: usize = 500;
const MAX_USERS: usize = 200;
const MAX_JSON: u64 = 1 << 20;
const BUDGET: Duration = Duration::from_millis(300);
const SINGLE: usize = 10;

const SOCKETS: &[&str] = &["docker.sock", "containerd.sock", "podman.sock", "crio.sock"];
const HOST_DIRS: &[&str] = &["/", "/etc", "/root", "/boot", "/usr", "/var/lib/docker", "/var/lib/containers"];
/// namespaces of Kubernetes system components that are legitimately privileged (CNI, kube-proxy, CSI, ingress, storage)
const SYSTEM_NS: &[&str] = &[
    "kube-system", "kube-public", "kube-node-lease", "kube-flannel", "calico-system", "calico-apiserver", "tigera-operator", "metallb-system",
    "longhorn-system", "ingress-nginx", "rook-ceph", "openebs", "local-path-storage", "cilium",
];

#[derive(Clone, Debug, PartialEq)]
pub enum Origin {
    /// Podman/CRI-O as root, not a Kubernetes pod
    Rootful,
    /// Podman (or a user-namespaced container): container root is not host root
    Rootless,
    /// Kubernetes pod in a system namespace
    KubeSystem(String),
    /// Kubernetes pod in another namespace
    Kube(String),
    /// toolbox/distrobox style development container (mounts the host's root at /run/host)
    DevBox,
}

/// Origin of a container from its OCI spec; `path_rootless` = the bundle lies below a user's runtime folder
pub fn origin_of(spec: &Value, path_rootless: bool) -> Origin {
    let ann = &spec["annotations"];
    let ns = ann.get("io.kubernetes.pod.namespace").or_else(|| ann.get("io.kubernetes.cri.sandbox-namespace")).and_then(|v| v.as_str());
    if let Some(ns) = ns {
        return if SYSTEM_NS.contains(&ns) { Origin::KubeSystem(ns.to_string()) } else { Origin::Kube(ns.to_string()) };
    }
    // user namespace: container uid 0 maps to a non-zero host uid
    let mapped = spec["linux"]["uidMappings"].as_array().is_some_and(|m| m.iter().any(|x| x["containerID"].as_u64() == Some(0) && x["hostID"].as_u64().unwrap_or(0) != 0));
    // toolbox/distrobox mount the host's root at /run/host (checked in a real Podman spec, 2026-12-11: engine labels are NOT in the spec).
    // Only a *rootless* container can be such a box: a rootful container with this mount keeps its full rating.
    let dev_mount = spec["mounts"].as_array().is_some_and(|m| m.iter().any(|x| x["destination"].as_str() == Some("/run/host") && x["source"].as_str() == Some("/")));
    if (path_rootless || mapped) && dev_mount {
        return Origin::DevBox;
    }
    if path_rootless || mapped {
        Origin::Rootless
    } else {
        Origin::Rootful
    }
}

fn origin_text(o: &Origin) -> String {
    match o {
        Origin::Rootful => "rootful container (container root = host root)".into(),
        Origin::Rootless => "rootless container (container root is an unprivileged user on the host)".into(),
        Origin::KubeSystem(ns) => format!("Kubernetes system pod (namespace {ns})"),
        Origin::Kube(ns) => format!("Kubernetes pod (namespace {ns})"),
        Origin::DevBox => "development box (toolbox/distrobox style, host root mounted at /run/host)".into(),
    }
}

fn host_dir(src: &str) -> String {
    let s = src.trim_end_matches('/');
    if s.is_empty() { "/".into() } else { s.to_string() }
}

/// Risks of one container from its OCI runtime spec. Pure.
pub fn risks_oci(spec: &Value, name: &str, origin: &Origin) -> Vec<Risk> {
    let mut out = Vec::new();
    // severity per origin: (privileged, socket, host folder, host namespace)
    let (p, s, h, n) = match origin {
        Origin::Rootful => (Severity::High, Severity::Medium, Severity::High, Severity::Low),
        Origin::Rootless => (Severity::Low, Severity::Low, Severity::Low, Severity::Info),
        Origin::KubeSystem(_) | Origin::DevBox => (Severity::Info, Severity::Info, Severity::Info, Severity::Info),
        Origin::Kube(_) => (Severity::Medium, Severity::Medium, Severity::Medium, Severity::Info),
    };
    let ctx = origin_text(origin);
    let caps: Vec<String> = spec["process"]["capabilities"]["bounding"].as_array().map(|a| a.iter().filter_map(|c| c.as_str().map(|s| s.to_ascii_uppercase())).collect()).unwrap_or_default();
    let strong: Vec<&String> = caps.iter().filter(|c| matches!(c.trim_start_matches("CAP_"), "SYS_ADMIN" | "SYS_MODULE")).collect();
    if !strong.is_empty() || caps.len() >= 30 {
        let how = if caps.len() >= 30 { format!("{} capabilities (all of them: --privileged)", caps.len()) } else { format!("capabilities {}", strong.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")) };
        let no_masks = spec["linux"]["maskedPaths"].as_array().is_none_or(|m| m.is_empty());
        out.push(Risk {
            check: "container_privileged",
            severity: p,
            title: format!("Container runs privileged: {name}"),
            detail: format!("Type: {ctx}\nSetting: {how}{}\nA privileged container has full access to the host's devices and kernel – whoever takes over the container can take over the server.", if no_masks { " (no masked paths)" } else { "" }),
        });
    }
    let mut mounts: Vec<(String, String, bool)> = spec["mounts"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|m| m["type"].as_str().is_none_or(|t| t == "bind") || m["options"].as_array().is_some_and(|o| o.iter().any(|x| matches!(x.as_str(), Some("bind" | "rbind")))))
                .map(|m| {
                    let ro = m["options"].as_array().is_some_and(|o| o.iter().any(|x| x.as_str() == Some("ro")));
                    (m["source"].as_str().unwrap_or("").to_string(), m["destination"].as_str().unwrap_or("").to_string(), !ro)
                })
                .filter(|(s, _, _)| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    mounts.sort();
    for (src, dst, rw) in mounts {
        let base = src.rsplit('/').next().unwrap_or("");
        if SOCKETS.contains(&base) {
            out.push(Risk {
                check: "container_docker_socket",
                severity: s,
                title: format!("Container socket mounted into container: {name}"),
                detail: format!("Type: {ctx}\nMount: {src} → {dst}\nThe socket gives full control over the container engine and thus over the host (even when mounted read-only) – legitimate for some tools, but a break-in into that container is a break-in into the server."),
            });
        } else if rw && HOST_DIRS.contains(&host_dir(&src).as_str()) && dst != "/run/host" {
            out.push(Risk {
                check: "container_host_mount",
                severity: h,
                title: format!("Host system folder mounted writable into container: {name}"),
                detail: format!("Type: {ctx}\nMount: {src} → {dst} (writable)\nThe container can change system files of the host (users, SSH keys, services) – a break-in into the container is a break-in into the server."),
            });
        }
    }
    // host namespaces: a namespace type missing from the list = the host's (only judged outside Kubernetes: hostNetwork is common there)
    if let Some(ns) = spec["linux"]["namespaces"].as_array() {
        if !matches!(origin, Origin::KubeSystem(_) | Origin::Kube(_) | Origin::DevBox) && !ns.is_empty() {
            let has = |t: &str| ns.iter().any(|x| x["type"].as_str() == Some(t) && x["path"].as_str().is_none_or(|p| !p.starts_with("/proc/1/")));
            let mut shared = Vec::new();
            if !has("pid") {
                shared.push("PID");
            }
            if !shared.is_empty() {
                out.push(Risk {
                    check: "container_host_namespace",
                    severity: n,
                    title: format!("Container shares the host namespace: {name}"),
                    detail: format!("Type: {ctx}\nShared with the host: {}\nThe container sees all processes of the host (--pid=host). Common for monitoring exporters; for other containers it removes an isolation layer. (The network namespace is not judged: Podman lists it only after the start.)", shared.join(", ")),
                });
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Discovery of running containers

/// A running container: where its OCI spec may lie (first existing file wins) and whether it is a user's (rootless) container
#[derive(Debug, Clone)]
pub struct Bundle {
    pub id: String,
    pub runtime: &'static str,
    pub configs: Vec<String>,
    pub rootless: bool,
}

fn read_dir_names(path: &str, max: usize) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(path) else { return Vec::new() };
    rd.flatten().take(max).filter_map(|e| e.file_name().into_string().ok()).collect()
}

/// plain file (no symlink, no FIFO/device) up to `max` bytes
fn small_file(path: &str, max: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    let m = std::fs::symlink_metadata(path).ok()?;
    if !m.file_type().is_file() || m.len() > max {
        return None;
    }
    let mut v = Vec::new();
    std::fs::File::open(path).ok()?.take(max).read_to_end(&mut v).ok()?;
    Some(v)
}

fn pid_alive(prefix: &str, pidfile: &str) -> bool {
    let Some(b) = small_file(pidfile, 64) else { return false };
    let Some(pid) = String::from_utf8_lossy(&b).trim().parse::<u32>().ok().filter(|p| *p > 0) else { return false };
    std::fs::symlink_metadata(format!("{prefix}/proc/{pid}")).is_ok()
}

fn is_id(s: &str) -> bool {
    s.len() >= 12 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// home folder of a uid from `/etc/passwd`
fn home_of(passwd: &str, uid: &str) -> Option<String> {
    passwd.lines().filter(|l| !l.starts_with('#')).find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 6 && f[2] == uid && f[5].starts_with('/')).then(|| f[5].trim_end_matches('/').to_string())
    })
}

/// All running containers below `prefix` (tests: a temporary root; the real system: "").
///
/// Layout of Podman 6.2.1 / crun, read from a real `podman init` (2026-12-11, fixtures/podman): the OCI spec lies in the
/// *static* folder `<graphroot>/overlay-containers/<id>/userdata/config.json` (rootful `/var/lib/containers/storage`, rootless
/// `~/.local/share/containers/storage`), the `pidfile` in the *run* folder `<runroot>/overlay-containers/<id>/userdata/`
/// (rootful `/run/containers/storage`, rootless `/run/user/<uid>/containers`). CRI-O keeps its bundle in the run folder.
/// A rootless spec in a home folder is only read when that home is not on a network/FUSE mount (a stat there may hang).
pub fn discover(prefix: &str) -> Vec<Bundle> {
    let t0 = Instant::now();
    let mut out: Vec<Bundle> = Vec::new();
    let passwd = std::fs::read_to_string(format!("{prefix}/etc/passwd")).unwrap_or_default();
    let net = crate::secrets::netfs_mounts(&std::fs::read_to_string(format!("{prefix}/proc/self/mountinfo")).unwrap_or_default());
    let on_net = |p: &str| net.iter().any(|m| p == m || p.strip_prefix(m.as_str()).is_some_and(|r| r.starts_with('/')));
    // (run folder with overlay-containers, static folder or None, rootless, folder with crun/runc state)
    let mut roots: Vec<(String, Option<String>, bool, String)> =
        vec![("/run/containers/storage/overlay-containers".into(), Some("/var/lib/containers/storage/overlay-containers".into()), false, "/run".into())];
    for u in read_dir_names(&format!("{prefix}/run/user"), MAX_USERS).into_iter().filter(|u| !u.is_empty() && u.bytes().all(|b| b.is_ascii_digit())) {
        let stat = home_of(&passwd, &u).filter(|h| !on_net(h)).map(|h| format!("{h}/.local/share/containers/storage/overlay-containers"));
        roots.push((format!("/run/user/{u}/containers/overlay-containers"), stat, true, format!("/run/user/{u}")));
    }
    // without a login manager: /tmp/containers-user-<uid> (the folder must belong to that user, a foreign one is ignored)
    for n in read_dir_names(&format!("{prefix}/tmp"), 2000).into_iter().filter(|n| n.starts_with("containers-user-")).take(MAX_USERS) {
        let uid = n.trim_start_matches("containers-user-");
        let owner = std::fs::symlink_metadata(format!("{prefix}/tmp/{n}")).ok().map(|m| (m.file_type().is_dir(), m.uid()));
        if let (Ok(u), Some((true, o))) = (uid.parse::<u32>(), owner) {
            if o == u {
                let stat = home_of(&passwd, uid).filter(|h| !on_net(h)).map(|h| format!("{h}/.local/share/containers/storage/overlay-containers"));
                roots.push((format!("/tmp/{n}/containers/overlay-containers"), stat, true, format!("/tmp/{n}")));
            }
        }
    }
    for (run, stat, rootless, state) in roots {
        for id in read_dir_names(&format!("{prefix}{run}"), MAX_BUNDLES) {
            if t0.elapsed() > BUDGET || out.len() >= MAX_BUNDLES * 2 {
                return out;
            }
            if !is_id(&id) {
                continue;
            }
            let ud = format!("{run}/{id}/userdata");
            let alive = pid_alive(prefix, &format!("{prefix}{ud}/pidfile"))
                || [format!("{prefix}{state}/crun/{id}"), format!("{prefix}{state}/runc/{id}"), format!("{prefix}{state}/youki/{id}")].iter().any(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()));
            if !alive {
                continue;
            }
            let mut configs = Vec::new();
            if let Some(s) = &stat {
                configs.push(format!("{prefix}{s}/{id}/userdata/config.json"));
            }
            configs.push(format!("{prefix}{ud}/config.json"));
            out.push(Bundle { id, runtime: "Podman/CRI-O", configs, rootless });
        }
    }
    // containerd (K3s, Kubernetes with containerd, nerdctl): every namespace except Docker's `moby`
    for base in ["/run/containerd/io.containerd.runtime.v2.task", "/run/k3s/containerd/io.containerd.runtime.v2.task"] {
        for ns in read_dir_names(&format!("{prefix}{base}"), 50).into_iter().filter(|n| n != "moby") {
            for id in read_dir_names(&format!("{prefix}{base}/{ns}"), MAX_BUNDLES) {
                if t0.elapsed() > BUDGET || out.len() >= MAX_BUNDLES * 2 {
                    return out;
                }
                if !is_id(&id) {
                    continue;
                }
                let dir = format!("{prefix}{base}/{ns}/{id}");
                if pid_alive(prefix, &format!("{dir}/init.pid")) {
                    out.push(Bundle { id, runtime: "containerd", configs: vec![format!("{dir}/config.json")], rootless: false });
                }
            }
        }
    }
    out
}

/// rootful Podman/CRI-O containers from `containers.json` (graphroot): id → (first name, image name); empty when unreadable
fn names(prefix: &str) -> std::collections::HashMap<String, (String, String)> {
    let mut m = std::collections::HashMap::new();
    let Some(b) = small_file(&format!("{prefix}/var/lib/containers/storage/overlay-containers/containers.json"), 4 << 20) else { return m };
    let Ok(v) = serde_json::from_slice::<Value>(&b) else { return m };
    for c in v.as_array().into_iter().flatten().take(2000) {
        if let (Some(id), Some(n)) = (c["id"].as_str(), c["names"].as_array().and_then(|a| a.first()).and_then(|n| n.as_str())) {
            // `metadata` is a JSON text with `image-name`
            let image = c["metadata"].as_str().and_then(|s| serde_json::from_str::<Value>(s).ok()).and_then(|j| j["image-name"].as_str().map(str::to_string)).unwrap_or_default();
            let clean = |s: &str, n: usize| s.chars().take(n).filter(|c| !c.is_control()).collect::<String>();
            m.insert(id.to_string(), (clean(n, 64), clean(&image, 120)));
        }
    }
    m
}

fn display_name(spec: &Value, id: &str, known: &std::collections::HashMap<String, (String, String)>) -> String {
    let short: String = id.chars().take(12).collect();
    let ann = &spec["annotations"];
    let pod = ann.get("io.kubernetes.pod.name").or_else(|| ann.get("io.kubernetes.cri.sandbox-name")).and_then(|v| v.as_str());
    let ctr = ann.get("io.kubernetes.container.name").or_else(|| ann.get("io.kubernetes.cri.container-name")).and_then(|v| v.as_str());
    let n = match (known.get(id), pod, ctr) {
        (Some((n, _)), _, _) => n.clone(),
        (_, Some(p), Some(c)) => format!("{p}/{c}"),
        (_, _, Some(c)) => c.to_string(),
        _ => format!("container {short}"),
    };
    n.chars().take(80).filter(|c| !c.is_control()).collect()
}

/// All risks of the running containers below `prefix`: (risks with the origin, number of containers read)
pub fn scan(prefix: &str) -> (Vec<(Risk, Origin)>, usize) {
    let known = names(prefix);
    let mut all = Vec::new();
    let mut n = 0;
    for b in discover(prefix) {
        let Some(bytes) = b.configs.iter().find_map(|c| small_file(c, MAX_JSON)) else { continue };
        let Ok(spec) = serde_json::from_slice::<Value>(&bytes) else { continue };
        n += 1;
        let origin = origin_of(&spec, b.rootless);
        let name = display_name(&spec, &b.id, &known);
        for mut r in risks_oci(&spec, &name, &origin) {
            if let Some((_, img)) = known.get(&b.id).filter(|(_, i)| !i.is_empty()) {
                r.detail = r.detail.replacen('\n', &format!("\nImage: {img}\n"), 1);
            }
            all.push((r, origin.clone()));
        }
    }
    (all, n)
}

/// Bundling (noise): system pods of Kubernetes = one information line; more than `SINGLE` findings of one check = the first ten
/// plus one summary
pub fn bundle(risks: Vec<(Risk, Origin)>) -> Vec<Risk> {
    let mut out = Vec::new();
    let mut sys: Vec<(&'static str, String)> = Vec::new();
    let mut rest: Vec<Risk> = Vec::new();
    for (r, o) in risks {
        if matches!(o, Origin::KubeSystem(_) | Origin::DevBox) {
            sys.push((r.check, r.title.rsplit(": ").next().unwrap_or("").to_string()));
        } else {
            rest.push(r);
        }
    }
    if !sys.is_empty() {
        let mut names: Vec<String> = sys.iter().map(|(_, n)| n.clone()).collect();
        names.sort();
        names.dedup();
        out.push(Risk {
            check: "container_privileged",
            severity: Severity::Info,
            title: format!("{} system or development containers use elevated rights (privileged, host folders, sockets)", names.len()),
            detail: format!("Containers: {}{}\nKubernetes system pods (network plugin, kube-proxy, storage drivers) and toolbox/distrobox containers need these rights by design – information only.", names.iter().take(SINGLE).cloned().collect::<Vec<_>>().join(", "), if names.len() > SINGLE { ", …" } else { "" }),
        });
    }
    rest.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.title.cmp(&b.title)));
    let mut per: std::collections::BTreeMap<&'static str, usize> = std::collections::BTreeMap::new();
    let mut over: std::collections::BTreeMap<&'static str, (usize, Severity)> = std::collections::BTreeMap::new();
    for r in rest {
        let c = per.entry(r.check).or_insert(0);
        *c += 1;
        if *c <= SINGLE {
            out.push(r);
        } else {
            let e = over.entry(r.check).or_insert((0, r.severity));
            e.0 += 1;
            e.1 = e.1.max(r.severity);
        }
    }
    for (check, (n, sev)) in over {
        out.push(Risk { check, severity: sev, title: format!("{n} more containers with the same problem"), detail: format!("{n} further containers show the same setting; only the first {SINGLE} are listed.") });
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Engine configuration (information/low, never an alert)

/// `(line number, key, value)` of the active `key = value` lines of a TOML-like file, with the `[section]` in front
fn toml_lines(text: &str) -> Vec<(usize, String, String, String)> {
    let mut sec = String::new();
    let mut v = Vec::new();
    for (i, raw) in text.lines().enumerate().take(20_000) {
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if l.starts_with('[') {
            sec = l.trim_matches(|c| c == '[' || c == ']').trim().to_ascii_lowercase();
            continue;
        }
        if let Some((k, val)) = l.split_once('=') {
            v.push((i + 1, sec.clone(), k.trim().to_ascii_lowercase(), val.split(" #").next().unwrap_or("").trim().to_string()));
        }
    }
    v
}

fn finding(sev: Severity, title: &str, path: &str, detail: String) -> Risk {
    // `check` is "service_weak_protocol": hardening, never an alert; the path travels in the detail's first line
    Risk { check: "service_weak_protocol", severity: sev, title: title.into(), detail: format!("{path}\n{detail}") }
}

/// `containers.conf` (Podman/CRI-O defaults): switches that remove isolation. Standard files give nothing.
pub fn containers_conf(text: &str, path: &str) -> Vec<Risk> {
    let mut out = Vec::new();
    for (no, sec, k, v) in toml_lines(text) {
        let vl = v.to_ascii_lowercase();
        if sec == "containers" {
            match k.as_str() {
                "label" if vl == "false" => out.push(finding(Severity::Low, "Weak protocol enabled: container SELinux separation switched off", path, format!("'label = false' (line {no}): containers run without their own SELinux label, a break-out is no longer confined.\nFix: remove the line (default is true).") )),
                "seccomp_profile" if vl.contains("unconfined") => out.push(finding(Severity::Low, "Weak protocol enabled: container seccomp filter switched off", path, format!("'seccomp_profile = \"unconfined\"' (line {no}): containers may use every system call.\nFix: remove the line to restore the default profile."))),
                "default_capabilities" if vl.contains("sys_admin") || vl.contains("\"all\"") || vl.contains("sys_module") => out.push(finding(Severity::Medium, "Weak protocol enabled: containers get strong capabilities by default", path, format!("'default_capabilities' (line {no}) contains SYS_ADMIN/SYS_MODULE/ALL: every new container can nearly take over the host.\nFix: remove these entries and give single containers --cap-add only where needed."))),
                "userns" if vl.contains("\"host\"") => out.push(finding(Severity::Low, "Weak protocol enabled: containers share the host user namespace", path, format!("'userns = \"host\"' (line {no}): container root is host root.\nFix: remove the line or use 'auto'/'keep-id'."))),
                _ => {}
            }
        }
    }
    out
}

/// `registries.conf`: `insecure = true` (no TLS check for a registry)
pub fn registries_conf(text: &str, path: &str) -> Vec<Risk> {
    toml_lines(text)
        .into_iter()
        .filter(|(_, sec, k, v)| (sec == "[registry" || sec.starts_with("registry")) && k == "insecure" && v.eq_ignore_ascii_case("true"))
        .map(|(no, ..)| finding(Severity::Low, "Weak protocol enabled: container registry without TLS check", path, format!("'insecure = true' (line {no}): images from this registry are pulled without certificate check or over plain HTTP, they can be replaced on the way.\nFix: remove the line and use a registry with a valid certificate.")))
        .collect()
}

/// CRI-O `crio.conf` / `crio.conf.d/*.conf`: stream server and metrics reachable from other hosts
pub fn crio_conf(text: &str, path: &str) -> Vec<Risk> {
    let mut out = Vec::new();
    let lines = toml_lines(text);
    let get = |sec: &str, key: &str| lines.iter().rev().find(|(_, s, k, _)| s == sec && k == key).map(|(n, _, _, v)| (*n, v.trim_matches('"').to_string()));
    let open = |a: &str| !(a.is_empty() || a.starts_with("127.") || a == "localhost" || a == "::1" || a == "[::1]");
    if let Some((no, a)) = get("crio.api", "stream_address") {
        if open(&a) {
            out.push(finding(Severity::Low, "Weak protocol enabled: CRI-O stream server on all interfaces", path, format!("'stream_address' (line {no}) is not loopback: the exec/attach stream server answers other hosts without a login.\nFix: set stream_address = \"127.0.0.1\".")));
        }
    }
    if get("crio.metrics", "enable_metrics").is_some_and(|(_, v)| v.eq_ignore_ascii_case("true")) {
        if let Some((no, a)) = get("crio.metrics", "metrics_host") {
            if open(&a) {
                out.push(finding(Severity::Low, "Weak protocol enabled: CRI-O metrics without login on all interfaces", path, format!("'metrics_host' (line {no}) is not loopback while metrics are enabled: container names and counters are readable by other hosts.\nFix: set metrics_host = \"127.0.0.1\".")));
            }
        }
    }
    out
}

/// Quadlet `*.container` unit: options that remove isolation (file only; whether the service runs is not checked)
pub fn quadlet(text: &str, path: &str) -> Vec<Risk> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate().take(5000) {
        let l = raw.trim();
        if l.starts_with('#') || l.starts_with(';') {
            continue;
        }
        let Some((k, v)) = l.split_once('=') else { continue };
        let (k, v) = (k.trim(), v.trim());
        let vl = v.to_ascii_lowercase();
        let no = i + 1;
        let (sev, what): (Severity, Option<&str>) = match k {
            "PodmanArgs" if vl.contains("--privileged") => (Severity::Low, Some("PodmanArgs=--privileged")),
            "AddCapability" if vl.contains("sys_admin") || vl.contains("sys_module") || vl == "all" => (Severity::Low, Some("AddCapability with SYS_ADMIN/ALL")),
            "Volume" if v.split(':').next().is_some_and(|s| HOST_DIRS.contains(&host_dir(s).as_str())) && !vl.split(':').skip(2).any(|o| o.split(',').any(|x| x == "ro")) => (Severity::Low, Some("Volume= mounts a host system folder writable")),
            "Volume" if SOCKETS.iter().any(|s| vl.contains(s)) => (Severity::Low, Some("Volume= mounts a container socket")),
            "Network" if vl == "host" => (Severity::Info, Some("Network=host")),
            "SecurityLabelDisable" if vl == "true" => (Severity::Info, Some("SecurityLabelDisable=true")),
            "PidsLimit" if vl == "0" => (Severity::Info, Some("PidsLimit=0")),
            _ => (Severity::Info, None),
        };
        if let Some(w) = what {
            out.push(finding(sev, "Weak protocol enabled: Quadlet container with reduced isolation", path, format!("'{w}' (line {no}): the container this unit starts has less isolation than a default container. Whether the unit runs now is not checked.\nFix: remove the option unless the service needs it.")));
        }
    }
    out
}

fn conf_files(prefix: &str) -> Vec<(String, &'static str)> {
    let mut v: Vec<(String, &'static str)> = Vec::new();
    for f in ["/etc/containers/containers.conf", "/usr/share/containers/containers.conf"] {
        v.push((f.into(), "containers"));
    }
    for n in read_dir_names(&format!("{prefix}/etc/containers/containers.conf.d"), 50) {
        if n.ends_with(".conf") {
            v.push((format!("/etc/containers/containers.conf.d/{n}"), "containers"));
        }
    }
    v.push(("/etc/containers/registries.conf".into(), "registries"));
    for n in read_dir_names(&format!("{prefix}/etc/containers/registries.conf.d"), 50) {
        if n.ends_with(".conf") {
            v.push((format!("/etc/containers/registries.conf.d/{n}"), "registries"));
        }
    }
    v.push(("/etc/crio/crio.conf".into(), "crio"));
    for n in read_dir_names(&format!("{prefix}/etc/crio/crio.conf.d"), 50) {
        if n.ends_with(".conf") {
            v.push((format!("/etc/crio/crio.conf.d/{n}"), "crio"));
        }
    }
    for n in read_dir_names(&format!("{prefix}/etc/containers/systemd"), 200) {
        if n.ends_with(".container") {
            v.push((format!("/etc/containers/systemd/{n}"), "quadlet"));
        }
    }
    v.sort();
    v
}

/// Engine configuration files below `prefix` (system files only – no home folders, they may lie on a network share)
pub fn config_risks(prefix: &str) -> Vec<Risk> {
    let mut out = Vec::new();
    for (f, kind) in conf_files(prefix) {
        let Some(b) = small_file(&format!("{prefix}{f}"), MAX_JSON) else { continue };
        let t = String::from_utf8_lossy(&b);
        out.extend(match kind {
            "containers" => containers_conf(&t, &f),
            "registries" => registries_conf(&t, &f),
            "crio" => crio_conf(&t, &f),
            _ => quadlet(&t, &f),
        });
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Control sockets (CRI-O, K3s containerd): mode only

/// `lstat` of the sockets that `protect::docker_socket` does not cover: CRI-O and K3s' containerd
pub fn socket_hits(prefix: &str) -> Vec<crate::protect::Hit> {
    let groups = std::fs::read_to_string(format!("{prefix}/etc/group")).unwrap_or_default();
    let mut out = Vec::new();
    for p in ["/run/crio/crio.sock", "/run/k3s/containerd/containerd.sock"] {
        let Ok(m) = std::fs::symlink_metadata(format!("{prefix}{p}")) else { continue };
        if !m.file_type().is_socket() {
            continue;
        }
        let gid = m.gid();
        let name = groups.lines().find_map(|l| {
            let mut f = l.split(':');
            let (n, _, id) = (f.next()?, f.next()?, f.next()?);
            (id.parse::<u32>().ok()? == gid).then(|| n.to_string())
        });
        if let Some(mut h) = crate::protect::socket_judge(p, m.mode(), m.uid(), gid, name.as_deref()) {
            if p.contains("crio") {
                h.title = h.title.replacen("Docker", "CRI-O", 1);
            }
            out.push(h);
        }
    }
    out
}

/// Entry point of the check run
pub fn check(ctx: &mut Ctx) {
    let pre = ctx.cfg.sysroot.trim_end_matches('/').to_string();
    let p2 = pre.clone();
    // containers only on the real system (a mounted foreign root has no running containers); configuration and sockets everywhere
    let live = pre.is_empty();
    let Some((risks, n, cfg, socks)) = crate::secrets::run_timed(6, move || {
        let (r, n) = if live { scan(&p2) } else { (Vec::new(), 0) };
        (bundle(r), n, config_risks(&p2), socket_hits(&p2))
    }) else {
        ctx.stat("oci_timeout", 1);
        return;
    };
    for r in risks {
        // the host-namespace note is a hardening hint (never part of the compromise score); the others rate like the Docker findings
        let cat = if r.check == "container_host_namespace" { Category::Hardening } else { Category::Runtime };
        ctx.add(r.severity, cat, r.check, r.title, None, Some(r.detail));
    }
    for r in cfg {
        // the first line of the detail is the file
        let (path, detail) = r.detail.split_once('\n').map(|(a, b)| (Some(format!("{pre}{a}")), b.to_string())).unwrap_or((None, r.detail.clone()));
        ctx.add(r.severity, Category::Hardening, r.check, r.title, path, Some(detail));
    }
    for h in socks {
        ctx.add(h.sev, h.cat, h.check, h.title, Some(format!("{pre}{}", h.path)), Some(h.detail));
    }
    ctx.stat("oci_containers", n);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    fn spec(caps: &[&str], mounts: Value, ns: &[&str], ann: Value) -> Value {
        json!({"process": {"capabilities": {"bounding": caps}}, "mounts": mounts, "linux": {"namespaces": ns.iter().map(|t| json!({"type": t})).collect::<Vec<_>>(), "maskedPaths": ["/proc/kcore"]}, "annotations": ann})
    }
    const STD_NS: &[&str] = &["pid", "network", "ipc", "uts", "mount"];
    const DEFAULT_CAPS: &[&str] = &["CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL", "CAP_NET_BIND_SERVICE", "CAP_SETFCAP", "CAP_SETGID", "CAP_SETPCAP", "CAP_SETUID", "CAP_SYS_CHROOT"];

    fn r(s: &Value, o: Origin) -> Vec<(&'static str, Severity)> {
        risks_oci(s, "web", &o).iter().map(|x| (x.check, x.severity)).collect()
    }

    #[test]
    fn harmless_container_gives_nothing() {
        let m = json!([{"destination": "/data", "type": "bind", "source": "/srv/app", "options": ["rbind", "rw"]}]);
        assert!(r(&spec(&["CAP_CHOWN", "CAP_NET_BIND_SERVICE"], m, STD_NS, json!({})), Origin::Rootful).is_empty());
        assert!(r(&spec(DEFAULT_CAPS, json!([]), STD_NS, json!({})), Origin::Rootful).is_empty());
        assert!(risks_oci(&json!({}), "x", &Origin::Rootful).is_empty());
        assert!(risks_oci(&Value::Null, "x", &Origin::Rootful).is_empty());
    }

    #[test]
    fn privileged_by_origin() {
        let s = spec(&["CAP_CHOWN", "CAP_SYS_ADMIN"], json!([]), STD_NS, json!({}));
        assert_eq!(r(&s, Origin::Rootful), vec![("container_privileged", Severity::High)]);
        assert_eq!(r(&s, Origin::Rootless), vec![("container_privileged", Severity::Low)]);
        assert_eq!(r(&s, Origin::Kube("shop".into())), vec![("container_privileged", Severity::Medium)]);
        assert_eq!(r(&s, Origin::KubeSystem("kube-system".into())), vec![("container_privileged", Severity::Info)]);
        let all: Vec<&str> = (0..41).map(|_| "CAP_X").collect();
        assert_eq!(r(&spec(&all, json!([]), STD_NS, json!({})), Origin::Rootful), vec![("container_privileged", Severity::High)], "all capabilities");
        assert_eq!(r(&spec(&["CAP_SYS_MODULE"], json!([]), STD_NS, json!({})), Origin::Rootful).len(), 1);
        let t = &risks_oci(&s, "web", &Origin::Rootful)[0];
        assert_eq!(t.title, "Container runs privileged: web");
    }

    #[test]
    fn mounts_sockets_and_folders() {
        let m = |src: &str, opts: Value| spec(DEFAULT_CAPS, json!([{"destination": "/x", "type": "bind", "source": src, "options": opts}]), STD_NS, json!({}));
        assert_eq!(r(&m("/run/podman/podman.sock", json!(["rbind"])), Origin::Rootful), vec![("container_docker_socket", Severity::Medium)]);
        assert_eq!(r(&m("/run/podman/podman.sock", json!(["rbind", "ro"])), Origin::Rootful), vec![("container_docker_socket", Severity::Medium)], "read-only does not help for a socket");
        assert_eq!(r(&m("/run/user/1000/podman/podman.sock", json!(["rbind"])), Origin::Rootless), vec![("container_docker_socket", Severity::Low)]);
        assert_eq!(r(&m("/", json!(["rbind", "rw"])), Origin::Rootful), vec![("container_host_mount", Severity::High)]);
        assert_eq!(r(&m("/etc", json!(["rbind", "rw"])), Origin::Rootful), vec![("container_host_mount", Severity::High)]);
        assert_eq!(r(&m("/etc/", json!(["rbind"])), Origin::Rootful), vec![("container_host_mount", Severity::High)], "no ro option = writable");
        assert!(r(&m("/", json!(["ro", "rbind"])), Origin::Rootful).is_empty(), "read-only root is fine (same as docker.rs)");
        assert!(r(&m("/etc", json!(["rbind", "ro"])), Origin::Rootful).is_empty());
        assert!(r(&m("/srv/data", json!(["rbind"])), Origin::Rootful).is_empty());
        // tmpfs/proc mounts never count
        let t = spec(DEFAULT_CAPS, json!([{"destination": "/tmp", "type": "tmpfs", "source": "tmpfs"}, {"destination": "/proc", "type": "proc", "source": "proc"}]), STD_NS, json!({}));
        assert!(r(&t, Origin::Rootful).is_empty());
        // a mount without type but with source / (older Podman): counts as bind
        let t = spec(DEFAULT_CAPS, json!([{"destination": "/host", "source": "/", "options": ["rbind"]}]), STD_NS, json!({}));
        assert_eq!(r(&t, Origin::Rootful).len(), 1);
    }

    #[test]
    fn host_namespaces_are_low_and_not_for_kubernetes() {
        let s = spec(DEFAULT_CAPS, json!([]), &["network", "ipc", "uts", "mount"], json!({}));
        assert_eq!(r(&s, Origin::Rootful), vec![("container_host_namespace", Severity::Low)], "no pid namespace");
        // the network namespace is not judged: Podman writes it into the spec only after the start (real spec, 2026-12-11)
        let s = spec(DEFAULT_CAPS, json!([]), &["pid", "ipc", "uts", "mount"], json!({}));
        assert!(r(&s, Origin::Rootful).is_empty());
        let s = spec(DEFAULT_CAPS, json!([]), &["network", "mount"], json!({}));
        assert_eq!(r(&s, Origin::Rootless), vec![("container_host_namespace", Severity::Info)]);
        assert!(r(&s, Origin::KubeSystem("kube-system".into())).is_empty(), "hostNetwork is normal in Kubernetes");
        assert!(r(&s, Origin::Kube("shop".into())).is_empty());
        // an empty list (not given at all) says nothing
        assert!(r(&json!({"linux": {"namespaces": []}}), Origin::Rootful).is_empty());
    }

    #[test]
    fn origin_detection() {
        let k = |ns: &str| json!({"annotations": {"io.kubernetes.pod.namespace": ns}});
        assert_eq!(origin_of(&k("kube-system"), false), Origin::KubeSystem("kube-system".into()));
        assert_eq!(origin_of(&k("shop"), false), Origin::Kube("shop".into()));
        // containerd annotation spelling
        assert_eq!(origin_of(&json!({"annotations": {"io.kubernetes.cri.sandbox-namespace": "calico-system"}}), false), Origin::KubeSystem("calico-system".into()));
        assert_eq!(origin_of(&json!({}), false), Origin::Rootful);
        assert_eq!(origin_of(&json!({}), true), Origin::Rootless);
        let mapped = json!({"linux": {"uidMappings": [{"containerID": 0, "hostID": 1000, "size": 1}, {"containerID": 1, "hostID": 100000, "size": 65536}]}});
        assert_eq!(origin_of(&mapped, false), Origin::Rootless);
        let identity = json!({"linux": {"uidMappings": [{"containerID": 0, "hostID": 0, "size": 65536}]}});
        assert_eq!(origin_of(&identity, false), Origin::Rootful);
        // toolbox/distrobox
        let tb = json!({"mounts": [{"destination": "/run/host", "source": "/", "type": "bind", "options": ["rbind", "rw"]}]});
        assert_eq!(origin_of(&tb, true), Origin::DevBox, "rootless box with the host root at /run/host");
        assert_eq!(origin_of(&tb, false), Origin::Rootful, "a ROOTFUL container with this mount keeps its full rating (no way around the alarm)");
        // a different source or labels alone (labels are not in the spec) do not make a box
        let other = json!({"mounts": [{"destination": "/run/host", "source": "/tmp", "type": "bind", "options": ["rbind"]}]});
        assert_eq!(origin_of(&other, true), Origin::Rootless);
        assert_eq!(origin_of(&json!({"annotations": {"manager": "distrobox"}}), true), Origin::Rootless);
    }

    #[test]
    fn toolbox_with_everything_is_information_and_bundled() {
        let s = spec(&["CAP_SYS_ADMIN"], json!([{"destination": "/run/host", "source": "/", "type": "bind", "options": ["rbind", "rw"]}, {"destination": "/etc", "source": "/etc", "type": "bind", "options": ["rbind", "rw"]}]), &["mount"], json!({}));
        let o = origin_of(&s, true);
        assert_eq!(o, Origin::DevBox);
        let v: Vec<(Risk, Origin)> = risks_oci(&s, "toolbox", &o).into_iter().map(|x| (x, o.clone())).collect();
        assert!(!v.is_empty() && v.iter().all(|(x, _)| x.severity == Severity::Info));
        let b = bundle(v);
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].severity, Severity::Info);
        assert!(b[0].title.starts_with("1 system or development containers"));
    }

    #[test]
    fn bundling_above_ten() {
        let s = spec(&["CAP_SYS_ADMIN"], json!([]), STD_NS, json!({}));
        let mut v = Vec::new();
        for i in 0..25 {
            for x in risks_oci(&s, &format!("c{i:02}"), &Origin::Rootful) {
                v.push((x, Origin::Rootful));
            }
        }
        let b = bundle(v);
        assert_eq!(b.len(), 11);
        assert_eq!(b.last().unwrap().title, "15 more containers with the same problem");
        assert_eq!(b.last().unwrap().severity, Severity::High);
    }

    // ----- discovery with files -----

    fn put(root: &std::path::Path, rel: &str, body: &str) {
        let p = root.join(rel.trim_start_matches('/'));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }
    const ID: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    fn bundle_at(root: &std::path::Path, base: &str, spec: &Value, alive: bool) {
        put(root, &format!("{base}/{ID}/userdata/config.json"), &spec.to_string());
        if alive {
            put(root, &format!("{base}/{ID}/userdata/pidfile"), "4242\n");
            std::fs::create_dir_all(root.join("proc/4242")).unwrap();
        }
    }

    #[test]
    fn rootful_rootless_and_stopped() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        let bad = spec(&["CAP_SYS_ADMIN"], json!([]), STD_NS, json!({}));
        bundle_at(p, "/run/containers/storage/overlay-containers", &bad, true);
        let (v, n) = scan(&p.to_string_lossy());
        assert_eq!(n, 1);
        assert_eq!(v.len(), 1);
        assert_eq!((v[0].0.check, v[0].0.severity, v[0].1.clone()), ("container_privileged", Severity::High, Origin::Rootful));
        // the name from containers.json
        put(p, "/var/lib/containers/storage/overlay-containers/containers.json", &format!("[{{\"id\": \"{ID}\", \"names\": [\"nginx-web\"], \"image\": \"x\"}}]"));
        assert_eq!(scan(&p.to_string_lossy()).0[0].0.title, "Container runs privileged: nginx-web");
        // stopped: pidfile without process → nothing
        std::fs::remove_dir(p.join("proc/4242")).unwrap();
        assert!(scan(&p.to_string_lossy()).0.is_empty());
        // alive again through the runtime state folder
        std::fs::create_dir_all(p.join(format!("run/crun/{ID}"))).unwrap();
        assert_eq!(scan(&p.to_string_lossy()).0.len(), 1);
        // rootless folder → low
        let d2 = tempfile::tempdir().unwrap();
        bundle_at(d2.path(), "/run/user/1000/containers/overlay-containers", &bad, true);
        let (v, _) = scan(&d2.path().to_string_lossy());
        assert_eq!((v[0].0.severity, v[0].1.clone()), (Severity::Low, Origin::Rootless));
    }

    #[test]
    fn containerd_k3s_and_docker_namespace() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        let sys = spec(&["CAP_SYS_ADMIN"], json!([]), STD_NS, json!({"io.kubernetes.cri.sandbox-namespace": "kube-system", "io.kubernetes.cri.container-name": "kube-proxy"}));
        let app = spec(&["CAP_SYS_ADMIN"], json!([]), STD_NS, json!({"io.kubernetes.cri.sandbox-namespace": "shop", "io.kubernetes.cri.container-name": "web", "io.kubernetes.cri.sandbox-name": "web-7d9"}));
        let mk = |base: &str, spec: &Value, id: &str| {
            put(p, &format!("{base}/{id}/config.json"), &spec.to_string());
            put(p, &format!("{base}/{id}/init.pid"), "4243");
        };
        std::fs::create_dir_all(p.join("proc/4243")).unwrap();
        mk("/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io", &sys, "a1b2c3d4e5f60718");
        mk("/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io", &app, "b1b2c3d4e5f60718");
        // Docker's own namespace is never judged here
        mk("/run/containerd/io.containerd.runtime.v2.task/moby", &app, "c1b2c3d4e5f60718");
        let (v, n) = scan(&p.to_string_lossy());
        assert_eq!(n, 2);
        let b = bundle(v);
        // one information line for the system pod + one medium finding for the pod in `shop`
        assert_eq!(b.len(), 2, "{b:?}");
        assert!(b.iter().any(|x| x.severity == Severity::Info && x.title.contains("system or development")));
        let m = b.iter().find(|x| x.severity == Severity::Medium).unwrap();
        assert_eq!(m.title, "Container runs privileged: web-7d9/web");
    }

    #[test]
    fn hard_cases() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        let base = "/run/containers/storage/overlay-containers";
        // truncated JSON, huge file, FIFO and symlink as config.json, garbage id folders
        put(p, &format!("{base}/{ID}/userdata/config.json"), "{\"process\": {\"capab");
        put(p, &format!("{base}/{ID}/userdata/pidfile"), "4242");
        std::fs::create_dir_all(p.join("proc/4242")).unwrap();
        assert_eq!(scan(&p.to_string_lossy()).1, 0, "damaged JSON is skipped");
        let big = format!("{{\"x\": \"{}\"}}", "a".repeat(2 << 20));
        put(p, &format!("{base}/{ID}/userdata/config.json"), &big);
        assert_eq!(scan(&p.to_string_lossy()).1, 0, "file above 1 MiB is not read");
        std::fs::remove_file(p.join(format!("{}/{ID}/userdata/config.json", base.trim_start_matches('/')))).unwrap();
        let f = std::ffi::CString::new(p.join(format!("{}/{ID}/userdata/config.json", base.trim_start_matches('/'))).to_string_lossy().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(f.as_ptr(), 0o666) }, 0);
        assert_eq!(scan(&p.to_string_lossy()).1, 0, "FIFO is never opened");
        std::fs::remove_file(p.join(format!("{}/{ID}/userdata/config.json", base.trim_start_matches('/')))).unwrap();
        std::os::unix::fs::symlink("/dev/zero", p.join(format!("{}/{ID}/userdata/config.json", base.trim_start_matches('/')))).unwrap();
        assert_eq!(scan(&p.to_string_lossy()).1, 0, "symlink is not followed");
        std::fs::create_dir_all(p.join(format!("{}/not-an-id/userdata", base.trim_start_matches('/')))).unwrap();
        assert_eq!(scan("/nonexistent-root").1, 0);
        // pidfile with garbage / zero / negative
        for body in ["", "0", "-1", "abc", "99999999999999999999"] {
            put(p, &format!("{base}/{ID}/userdata/pidfile"), body);
            assert!(!pid_alive(&p.to_string_lossy(), &format!("{}{base}/{ID}/userdata/pidfile", p.to_string_lossy())));
        }
    }

    #[test]
    fn foreign_tmp_folder_is_ignored() {
        // /tmp/containers-user-<uid> must belong to <uid>; a folder of another owner is not read (tests run as root: uid 5 ≠ owner 0)
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        let bad = spec(&["CAP_SYS_ADMIN"], json!([]), STD_NS, json!({}));
        bundle_at(p, "/tmp/containers-user-5/containers/overlay-containers", &bad, true);
        let owner = std::fs::symlink_metadata(p.join("tmp/containers-user-5")).unwrap().uid();
        if owner != 5 {
            assert_eq!(scan(&p.to_string_lossy()).1, 0);
        }
        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755));
    }

    // ----- configuration -----

    #[test]
    fn distribution_defaults_are_silent() {
        // the commented example of the Fedora/RHEL default file and an empty/minimal registries.conf
        let std_conf = "# Default containers.conf\n[containers]\n# label = true\n# seccomp_profile = \"/usr/share/containers/seccomp.json\"\n#default_capabilities = [\n#  \"CHOWN\",\n#]\n\n[engine]\n#cgroup_manager = \"systemd\"\n\n[network]\n";
        assert!(containers_conf(std_conf, "/etc/containers/containers.conf").is_empty());
        assert!(containers_conf("", "/x").is_empty());
        assert!(registries_conf("unqualified-search-registries = [\"registry.fedoraproject.org\", \"docker.io\"]\n\n[[registry]]\nlocation = \"example.org\"\n", "/x").is_empty());
        assert!(crio_conf("[crio]\n[crio.api]\nlisten = \"/var/run/crio/crio.sock\"\nstream_address = \"127.0.0.1\"\nstream_port = \"0\"\n[crio.metrics]\nenable_metrics = false\nmetrics_host = \"0.0.0.0\"\n", "/x").is_empty());
        assert!(quadlet("[Unit]\nDescription=web\n[Container]\nImage=docker.io/library/nginx\nPublishPort=8080:80\nVolume=/srv/web:/usr/share/nginx/html:ro\n[Install]\nWantedBy=default.target\n", "/x").is_empty());
    }

    #[test]
    fn weak_settings_are_found() {
        let c = containers_conf("[containers]\nlabel=false\nseccomp_profile=\"unconfined\"\nuserns = \"host\"\ndefault_capabilities = [\"CHOWN\", \"SYS_ADMIN\"]\n", "/etc/containers/containers.conf");
        assert_eq!(c.len(), 4);
        assert_eq!(c.iter().filter(|x| x.severity == Severity::Medium).count(), 1);
        assert_eq!(c.iter().filter(|x| x.severity == Severity::Low).count(), 3);
        assert!(c.iter().all(|x| x.check == "service_weak_protocol" && x.detail.starts_with("/etc/containers/containers.conf\n")));
        let r = registries_conf("[[registry]]\nlocation = \"reg.local:5000\"\ninsecure = true\n", "/etc/containers/registries.conf");
        assert_eq!(r.len(), 1);
        let cr = crio_conf("[crio.api]\nstream_address = \"0.0.0.0\"\n[crio.metrics]\nenable_metrics = true\nmetrics_host = \"0.0.0.0\"\n", "/etc/crio/crio.conf");
        assert_eq!(cr.len(), 2);
        let q = quadlet("[Container]\nImage=x\nPodmanArgs=--privileged --pid=host\nAddCapability=SYS_ADMIN\nVolume=/:/host\nVolume=/run/podman/podman.sock:/run/podman/podman.sock\nNetwork=host\nSecurityLabelDisable=true\nPidsLimit=0\nVolume=/etc:/hostetc:ro\n", "/etc/containers/systemd/x.container");
        assert_eq!(q.len(), 7, "{q:?}");
        assert_eq!(q.iter().filter(|x| x.severity == Severity::Low).count(), 4);
        // secrets never appear: the findings only quote option names
        assert!(!format!("{q:?}").contains("podman.sock:/run"));
    }

    #[test]
    fn config_files_and_sockets_from_a_root() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        assert!(config_risks(&p.to_string_lossy()).is_empty());
        put(p, "/etc/containers/containers.conf", "[containers]\nlabel = false\n");
        put(p, "/etc/containers/systemd/db.container", "[Container]\nNetwork=host\n");
        let c = config_risks(&p.to_string_lossy());
        assert_eq!(c.len(), 2);
        // sockets: only real sockets, mode judged by protect::socket_judge
        std::fs::create_dir_all(p.join("run/crio")).unwrap();
        let sock = p.join("run/crio/crio.sock");
        let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o666)).unwrap();
        let h = socket_hits(&p.to_string_lossy());
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].sev, Severity::High);
        assert!(h[0].title.starts_with("CRI-O control socket"), "{}", h[0].title);
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(socket_hits(&p.to_string_lossy()).is_empty());
        // a plain file named like the socket is never judged
        std::fs::create_dir_all(p.join("run/k3s/containerd")).unwrap();
        std::fs::write(p.join("run/k3s/containerd/containerd.sock"), "x").unwrap();
        std::fs::set_permissions(p.join("run/k3s/containerd/containerd.sock"), std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(socket_hits(&p.to_string_lossy()).is_empty());
    }
}

// ---------------------------------------------------------------------------------------------
// Podman API over TCP (listener-based, through `svcconf::CONF_CHECKS`)

/// `podman system service … tcp:HOST:PORT` (or `tcp://…`): the Podman API has no login of its own. Only judged with a real
/// listener (the severity follows its binding); a Unix socket gives no listener and no finding.
pub(crate) fn podman_api_reader(p: &crate::exposure::Proc, _fs: &tyrosd_core::rootfs::FsRoot) -> Vec<crate::svcconf::Finding> {
    use crate::svcconf::{Finding, Flaw, Tune};
    if !p.args.iter().any(|a| a.starts_with("tcp:") || a.starts_with("tcp://")) {
        return Vec::new();
    }
    vec![Finding {
        flaw: Flaw::NoAuth,
        tune: Tune::Raise,
        title: "Service without password reachable: Podman API".into(),
        file: None,
        line: 0,
        detail: "'podman system service' serves its API over TCP: the API has no login, whoever reaches the port can start containers with the host's disk mounted (= root on the server).\nFix: use the Unix socket (default) and an SSH tunnel for remote access, or bind to 127.0.0.1 only.".into(),
    }]
}

#[cfg(test)]
mod api_tests {
    use super::*;
    use crate::exposure::{Bound, Proc, Scope};

    fn run(args: &[&str], addr: &str, port: u16, scope: Scope, uid: u32) -> Vec<crate::exposure::Hit> {
        let b = Bound {
            proc: Proc { pid: 7, comm: "podman".into(), exe: "/usr/bin/podman".into(), args: args.iter().map(|s| s.to_string()).collect(), uid, ..Default::default() },
            addr: addr.into(),
            port,
            inner_port: port,
            scope,
        };
        let d = tempfile::tempdir().unwrap();
        let r = d.path().to_string_lossy().into_owned();
        crate::svcconf::analyze(&[b], &|_| Some(tyrosd_core::rootfs::FsRoot::host(&r))).0
    }

    #[test]
    fn tcp_api_only_with_a_listener_and_by_binding() {
        let a = ["podman", "system", "service", "--time=0", "tcp://0.0.0.0:2375"];
        let h = run(&a, "0.0.0.0", 2375, Scope::Public, 0);
        assert_eq!(h.len(), 1);
        assert_eq!((h[0].check, h[0].severity), ("service_no_auth", Severity::High));
        assert_eq!(h[0].title, "Service without password reachable: Podman API (0.0.0.0:2375)");
        // old spelling without slashes
        assert_eq!(run(&["podman", "system", "service", "tcp:0.0.0.0:2375"], "0.0.0.0", 2375, Scope::Public, 0).len(), 1);
        // private network: still high (Raise)
        assert_eq!(run(&a, "10.0.0.5", 2375, Scope::Private, 0)[0].severity, Severity::High);
        // loopback as non-root: nothing (plan test)
        assert!(run(&["podman", "system", "service", "tcp://127.0.0.1:8080"], "127.0.0.1", 8080, Scope::Loopback, 1000).is_empty());
        // Unix socket only: no TCP argument, nothing
        assert!(run(&["podman", "system", "service", "--time=0"], "0.0.0.0", 9999, Scope::Public, 0).is_empty());
        // other podman commands with a listener are not the API
        assert!(run(&["podman", "run", "nginx"], "0.0.0.0", 80, Scope::Public, 0).is_empty());
    }
}

/// Verbatim parts of the OCI specs that a real Podman 6.2.1 (crun) wrote with `podman create` + `podman init` on 2026-12-11
/// (full files: `ci/local/lab/infra/fixtures/podman/config-*.json`; mounts/capabilities/namespaces/annotations copied unchanged)
#[cfg(test)]
mod real_podman {
    use super::*;

    const HARMLESS: &str = r#"{"process":{"capabilities":{"bounding":["CAP_CHOWN","CAP_DAC_OVERRIDE","CAP_FOWNER","CAP_FSETID","CAP_KILL","CAP_NET_BIND_SERVICE","CAP_SETFCAP","CAP_SETGID","CAP_SETPCAP","CAP_SETUID","CAP_SYS_CHROOT"]}},
 "mounts":[{"destination":"/proc","type":"proc","source":"proc","options":["nosuid","noexec","nodev"]},{"destination":"/dev","type":"tmpfs","source":"tmpfs","options":["nosuid","strictatime","mode=755","size=65536k"]},{"destination":"/sys","type":"sysfs","source":"sysfs","options":["nosuid","noexec","nodev","ro"]},{"destination":"/etc/hosts","type":"bind","source":"/run/containers/storage/overlay-containers/e7b0bb232d5f9ed75a88a34806a2b424bd5f1c33ebeaeeabcb5c3abe2e2a2ff1/userdata/hosts","options":["bind","rprivate"]},{"destination":"/dev/shm","type":"bind","source":"/dev/shm","options":["bind","rprivate","nosuid","noexec","nodev"]},{"destination":"/sys/fs/cgroup","type":"cgroup","source":"cgroup","options":["rprivate","nosuid","noexec","nodev","relatime","ro"]}],
 "annotations":{"io.container.manager":"libpod","org.opencontainers.image.stopSignal":"15","org.systemd.property.KillSignal":"15","org.systemd.property.TimeoutStopUSec":"uint64 10000000"},
 "linux":{"namespaces":[{"type":"pid"},{"type":"mount"}],"maskedPaths":["/proc/acpi","/proc/kcore"],"seccomp":{"defaultAction":"SCMP_ACT_ERRNO"}}}"#;
    // `podman create --privileged` (inside a Docker container whose own bounding set limited the capabilities to these 15)
    const PRIVILEGED: &str = r#"{"process":{"capabilities":{"bounding":["CAP_AUDIT_WRITE","CAP_CHOWN","CAP_DAC_OVERRIDE","CAP_FOWNER","CAP_FSETID","CAP_KILL","CAP_MKNOD","CAP_NET_BIND_SERVICE","CAP_NET_RAW","CAP_SETFCAP","CAP_SETGID","CAP_SETPCAP","CAP_SETUID","CAP_SYS_ADMIN","CAP_SYS_CHROOT"]}},
 "mounts":[{"destination":"/proc","type":"proc","source":"proc","options":["nosuid","noexec","nodev"]},{"destination":"/dev/shm","type":"bind","source":"/dev/shm","options":["bind","rprivate","nosuid","noexec","nodev"]}],
 "annotations":{"io.container.manager":"libpod","io.podman.annotations.privileged":"TRUE","org.opencontainers.image.stopSignal":"15"},
 "linux":{"namespaces":[{"type":"pid"},{"type":"mount"}]}}"#;
    // `podman create -v /etc:/hostetc:rw -v /run/podman/podman.sock:/run/podman/podman.sock`
    const MOUNTS: &str = r#"{"process":{"capabilities":{"bounding":["CAP_CHOWN","CAP_KILL"]}},
 "mounts":[{"destination":"/hostetc","type":"bind","source":"/etc","options":["rw","rprivate","rbind"]},{"destination":"/proc","type":"proc","source":"proc","options":["nosuid","noexec","nodev"]},{"destination":"/run/podman/podman.sock","type":"bind","source":"/run/podman/podman.sock","options":["rprivate","rbind"]}],
 "annotations":{"io.container.manager":"libpod"},"linux":{"namespaces":[{"type":"pid"},{"type":"mount"}]}}"#;
    // `podman create --net=host -v /:/run/host` (toolbox style): the labels are NOT part of the spec
    const TOOLBOX: &str = r#"{"process":{"capabilities":{"bounding":["CAP_CHOWN"]}},
 "mounts":[{"destination":"/run/host","type":"bind","source":"/","options":["rprivate","rbind"]}],
 "annotations":{"io.container.manager":"libpod","org.opencontainers.image.stopSignal":"15"},"linux":{"namespaces":[{"type":"pid"},{"type":"mount"}]}}"#;

    fn j(s: &str) -> Value {
        serde_json::from_str(s).unwrap()
    }
    fn checks(s: &str, o: Origin) -> Vec<(&'static str, Severity)> {
        risks_oci(&j(s), "x", &o).iter().map(|r| (r.check, r.severity)).collect()
    }

    #[test]
    fn real_specs_are_judged_as_planned() {
        // the default container of the distribution: nothing (null line of T4-L1/L9)
        assert!(checks(HARMLESS, origin_of(&j(HARMLESS), false)).is_empty());
        assert_eq!(origin_of(&j(HARMLESS), false), Origin::Rootful);
        assert_eq!(checks(PRIVILEGED, Origin::Rootful), vec![("container_privileged", Severity::High)]);
        assert_eq!(checks(PRIVILEGED, Origin::Rootless), vec![("container_privileged", Severity::Low)]);
        let m = checks(MOUNTS, Origin::Rootful);
        assert!(m.contains(&("container_host_mount", Severity::High)) && m.contains(&("container_docker_socket", Severity::Medium)) && m.len() == 2, "{m:?}");
        // a rootful container with the host root at /run/host is NOT exempt, a rootless one is information
        let t = j(TOOLBOX);
        assert_eq!(origin_of(&t, false), Origin::Rootful);
        assert_eq!(origin_of(&t, true), Origin::DevBox);
        assert!(checks(TOOLBOX, Origin::Rootful).iter().all(|(_, s)| *s <= Severity::High));
    }

    #[test]
    fn real_layout_graphroot_config_runroot_pidfile() {
        // rootful Podman: spec in /var/lib/containers/storage, pidfile in /run/containers/storage (as found with Podman 6.2.1)
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        let id = "11b02cde94b79711a3074765ba520c485f68e3e1a02397d5a3e52affe55ebf51";
        let put = |rel: &str, body: &str| {
            let f = p.join(rel.trim_start_matches('/'));
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, body).unwrap();
        };
        put(&format!("/var/lib/containers/storage/overlay-containers/{id}/userdata/config.json"), PRIVILEGED);
        put("/var/lib/containers/storage/overlay-containers/containers.json", &format!("[{{\"id\":\"{id}\",\"names\":[\"db\"],\"image\":\"x\",\"metadata\":\"{{\\\"image-name\\\":\\\"docker.io/library/alpine:latest\\\",\\\"name\\\":\\\"db\\\"}}\"}}]"));
        // stopped container: spec exists, runroot folder does not → nothing
        assert!(scan(&p.to_string_lossy()).0.is_empty());
        put(&format!("/run/containers/storage/overlay-containers/{id}/userdata/pidfile"), "43");
        std::fs::create_dir_all(p.join("proc/43")).unwrap();
        let (v, n) = scan(&p.to_string_lossy());
        assert_eq!(n, 1);
        assert_eq!(v[0].0.title, "Container runs privileged: db");
        assert!(v[0].0.detail.contains("Image: docker.io/library/alpine:latest"), "{}", v[0].0.detail);
        // rootless: spec in the user's home (local), pidfile in /run/user/<uid>
        let d2 = tempfile::tempdir().unwrap();
        let q = d2.path();
        let put2 = |rel: &str, body: &str| {
            let f = q.join(rel.trim_start_matches('/'));
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, body).unwrap();
        };
        put2("/etc/passwd", "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n");
        put2(&format!("/home/alice/.local/share/containers/storage/overlay-containers/{id}/userdata/config.json"), PRIVILEGED);
        put2(&format!("/run/user/1000/containers/overlay-containers/{id}/userdata/pidfile"), "44");
        std::fs::create_dir_all(q.join("proc/44")).unwrap();
        let (v, n) = scan(&q.to_string_lossy());
        assert_eq!((n, v.len()), (1, 1));
        assert_eq!((v[0].0.severity, v[0].1.clone()), (Severity::Low, Origin::Rootless));
        // a home on a network share is never touched
        put2("/proc/self/mountinfo", "30 25 0:30 / /home/alice rw - nfs4 srv:/h rw\n");
        assert_eq!(scan(&q.to_string_lossy()).1, 0);
    }
}
