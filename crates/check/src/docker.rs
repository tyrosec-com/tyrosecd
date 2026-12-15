//! E9 (plan 2026-11-27, package D): risky settings of running Docker containers – read only from the container
//! configuration below /var/lib/docker/containers (no access to the Docker API, nothing is changed).
//! - privileged containers (or SYS_ADMIN/SYS_MODULE/ALL capabilities): a break-out to the host is trivial
//! - the Docker socket mounted into a container: whoever controls the container controls the host
//! - host system folders (/, /etc, /root, /boot, /usr) mounted writable

use crate::{Category, Ctx, Severity};

#[derive(Debug, PartialEq)]
pub struct Risk {
    pub check: &'static str,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
}

const SOCKETS: &[&str] = &["docker.sock", "containerd.sock", "podman.sock", "crio.sock"];
const HOST_DIRS: &[&str] = &["/", "/etc", "/root", "/boot", "/usr", "/var/lib/docker"];

/// Evaluate one container from config.v2.json and hostconfig.json
pub fn risks(config: &serde_json::Value, host: &serde_json::Value) -> Vec<Risk> {
    let mut out = Vec::new();
    if config["State"]["Running"].as_bool() != Some(true) {
        return out;
    }
    let name = config["Name"].as_str().unwrap_or("?").trim_start_matches('/').to_string();
    let image = config["Config"]["Image"].as_str().unwrap_or("?").to_string();
    let caps: Vec<String> = host["CapAdd"].as_array().map(|a| a.iter().filter_map(|c| c.as_str().map(|s| s.to_ascii_uppercase())).collect()).unwrap_or_default();
    let strong: Vec<&String> = caps.iter().filter(|c| matches!(c.trim_start_matches("CAP_"), "SYS_ADMIN" | "SYS_MODULE" | "ALL")).collect();
    if host["Privileged"].as_bool() == Some(true) || !strong.is_empty() {
        let how = if host["Privileged"].as_bool() == Some(true) { "--privileged".to_string() } else { format!("capabilities {}", strong.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")) };
        out.push(Risk {
            check: "container_privileged",
            severity: Severity::High,
            title: format!("Container runs privileged: {name}"),
            detail: format!("Image: {image}\nSetting: {how}\nA privileged container has full access to the host's devices and kernel – whoever takes over the container can take over the server."),
        });
    }
    let mounts = config["MountPoints"].as_object().cloned().unwrap_or_default();
    let mut list: Vec<(String, String, bool)> = mounts
        .values()
        .map(|m| (m["Source"].as_str().unwrap_or("").to_string(), m["Destination"].as_str().unwrap_or("").to_string(), m["RW"].as_bool().unwrap_or(true)))
        .filter(|(s, _, _)| !s.is_empty())
        .collect();
    list.sort();
    for (src, dst, rw) in list {
        let base = src.rsplit('/').next().unwrap_or("");
        if SOCKETS.contains(&base) {
            out.push(Risk {
                check: "container_docker_socket",
                severity: Severity::Medium,
                title: format!("Docker socket mounted into container: {name}"),
                detail: format!("Image: {image}\nMount: {src} → {dst}\nThe socket gives full control over Docker and thus over the host (even when mounted read-only) – legitimate for tools like Traefik, Portainer or Watchtower, but a break-in into that container is a break-in into the server."),
            });
        } else if rw && HOST_DIRS.contains(&host_dir(&src)) {
            out.push(Risk {
                check: "container_host_mount",
                severity: Severity::High,
                title: format!("Host system folder mounted writable into container: {name}"),
                detail: format!("Image: {image}\nMount: {src} → {dst} (writable)\nThe container can change system files of the host (users, SSH keys, services) – a break-in into the container is a break-in into the server."),
            });
        }
    }
    out
}

fn host_dir(src: &str) -> &str {
    let s = src.trim_end_matches('/');
    if s.is_empty() {
        "/"
    } else {
        s
    }
}

/// A container port published on the host (`docker run -p`, compose `ports:`)
#[derive(Debug, PartialEq, Clone)]
pub struct Published {
    pub container: String,
    /// address as bound on the host ("" / 0.0.0.0 / :: = every address)
    pub host_ip: String,
    pub host_port: u16,
    /// tcp | udp
    pub proto: String,
}

/// Published ports of one running container. The actual bindings come from config.v2.json (NetworkSettings.Ports, also
/// for `-P`), hostconfig.json (PortBindings) is the fallback. Host network: no bindings, the normal listeners apply.
/// Loopback bindings (127.0.0.1:8080:80) are not reachable from outside and are left out.
pub fn published(config: &serde_json::Value, host: &serde_json::Value) -> Vec<Published> {
    if config["State"]["Running"].as_bool() != Some(true) || host["NetworkMode"].as_str() == Some("host") {
        return Vec::new();
    }
    let name = config["Name"].as_str().unwrap_or("?").trim_start_matches('/').to_string();
    let ports = config["NetworkSettings"]["Ports"].as_object().filter(|m| !m.is_empty()).or_else(|| host["PortBindings"].as_object());
    let mut out = Vec::new();
    for (key, binds) in ports.into_iter().flatten() {
        let proto = key.split_once('/').map(|(_, p)| p).unwrap_or("tcp").to_string();
        for b in binds.as_array().into_iter().flatten() {
            let ip = b["HostIp"].as_str().unwrap_or("").to_string();
            let Some(port) = b["HostPort"].as_str().and_then(|p| p.parse::<u16>().ok()).filter(|p| *p > 0) else { continue };
            if ip.starts_with("127.") || ip == "::1" || ip == "localhost" {
                continue;
            }
            let p = Published { container: name.clone(), host_ip: ip, host_port: port, proto: proto.clone() };
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

/// Published ports of all running containers below `root` ("" = this system). Empty if Docker manages no firewall
/// rules (`"iptables": false` in daemon.json): then ports go through the normal INPUT chain.
pub fn published_ports(root: &str) -> Vec<Published> {
    let daemon = std::fs::read(format!("{root}/etc/docker/daemon.json")).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
    if daemon.as_ref().and_then(|d| d["iptables"].as_bool()) == Some(false) {
        return Vec::new();
    }
    let Ok(rd) = std::fs::read_dir(format!("{root}/var/lib/docker/containers")) else { return Vec::new() };
    let mut out = Vec::new();
    for e in rd.flatten().take(500) {
        let dir = e.path();
        let read = |f: &str| -> serde_json::Value {
            std::fs::read(dir.join(f)).ok().filter(|b| b.len() < 4 << 20).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
        };
        out.extend(published(&read("config.v2.json"), &read("hostconfig.json")));
        if out.len() > 500 {
            break;
        }
    }
    out
}

pub fn check(ctx: &mut Ctx) {
    let Ok(rd) = std::fs::read_dir("/var/lib/docker/containers") else { return };
    let mut n = 0;
    for e in rd.flatten().take(500) {
        let dir = e.path();
        let read = |f: &str| -> serde_json::Value {
            std::fs::read(dir.join(f)).ok().filter(|b| b.len() < 4 << 20).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
        };
        let (cfg, host) = (read("config.v2.json"), read("hostconfig.json"));
        if cfg.is_null() {
            continue;
        }
        n += 1;
        for r in risks(&cfg, &host) {
            match r.check {
                "container_privileged" => ctx.add(r.severity, Category::Runtime, "container_privileged", r.title, None, Some(r.detail)),
                "container_docker_socket" => ctx.add(r.severity, Category::Runtime, "container_docker_socket", r.title, None, Some(r.detail)),
                _ => ctx.add(r.severity, Category::Runtime, "container_host_mount", r.title, None, Some(r.detail)),
            }
        }
    }
    ctx.stat("docker_containers", n);
}

#[cfg(test)]
mod published_tests {
    use super::*;

    #[test]
    fn bindings() {
        let cfg = |ports: serde_json::Value| serde_json::json!({"Name": "/web", "State": {"Running": true}, "NetworkSettings": {"Ports": ports}});
        let host = serde_json::json!({"NetworkMode": "bridge"});
        let p = published(&cfg(serde_json::json!({"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}, {"HostIp": "::", "HostPort": "8080"}], "53/udp": [{"HostIp": "", "HostPort": "5353"}], "9000/tcp": null})), &host);
        let mut got: Vec<_> = p.iter().map(|x| (x.host_ip.as_str(), x.host_port, x.proto.as_str())).collect();
        got.sort();
        assert_eq!(got, vec![("", 5353, "udp"), ("0.0.0.0", 8080, "tcp"), ("::", 8080, "tcp")]);
        assert!(published(&cfg(serde_json::json!({"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8081"}]})), &host).is_empty(), "loopback only");
        assert!(published(&cfg(serde_json::json!({"80/tcp": [{"HostIp": "", "HostPort": "8080"}]})), &serde_json::json!({"NetworkMode": "host"})).is_empty());
        let stopped = serde_json::json!({"Name": "/x", "State": {"Running": false}, "NetworkSettings": {"Ports": {"80/tcp": [{"HostIp": "", "HostPort": "80"}]}}});
        assert!(published(&stopped, &host).is_empty());
        // fallback: PortBindings when NetworkSettings has none yet
        let fb = published(&serde_json::json!({"Name": "/y", "State": {"Running": true}}), &serde_json::json!({"PortBindings": {"6379/tcp": [{"HostIp": "", "HostPort": "6379"}]}}));
        assert_eq!(fb[0].host_port, 6379);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cfg(running: bool, mounts: serde_json::Value) -> serde_json::Value {
        json!({ "Name": "/web", "State": { "Running": running }, "Config": { "Image": "nginx:1.27" }, "MountPoints": mounts })
    }

    #[test]
    fn container_risks() {
        let host = json!({ "Privileged": false, "CapAdd": null });
        assert!(risks(&cfg(true, json!({})), &host).is_empty(), "harmless container");
        assert!(risks(&cfg(false, json!({})), &json!({ "Privileged": true })).is_empty(), "stopped");
        let r = risks(&cfg(true, json!({})), &json!({ "Privileged": true }));
        assert_eq!((r[0].check, r[0].severity), ("container_privileged", Severity::High));
        assert_eq!(r[0].title, "Container runs privileged: web");
        let r = risks(&cfg(true, json!({})), &json!({ "CapAdd": ["SYS_ADMIN", "NET_ADMIN"] }));
        assert_eq!(r[0].check, "container_privileged");
        assert!(risks(&cfg(true, json!({})), &json!({ "CapAdd": ["NET_ADMIN"] })).is_empty());
        let m = json!({
            "/var/run/docker.sock": { "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": false },
            "/host": { "Source": "/", "Destination": "/host", "RW": false },
            "/hostetc": { "Source": "/etc", "Destination": "/hostetc", "RW": true },
            "/data": { "Source": "/srv/app/data", "Destination": "/data", "RW": true },
        });
        let r = risks(&cfg(true, m), &host);
        let checks: Vec<_> = r.iter().map(|x| x.check).collect();
        assert_eq!(checks, vec!["container_host_mount", "container_docker_socket"], "read-only / and app data are fine: {r:?}");
    }
}
