//! Plan B6 / T1: Kubernetes control plane (kube-apiserver, etcd) and K3s – **configuration only**.
//!
//! The agent never talks to the Kubernetes API, to etcd or to a container runtime and never starts `kubectl`/`k3s`:
//! it reads the command line of the running process (`/proc/<pid>/cmdline`, already in `Proc.args`), the static pod
//! manifests below `/etc/kubernetes/manifests`, the K3s configuration (`/etc/rancher/k3s/config.yaml` + `config.yaml.d`)
//! and a few etcd files. Only services with a real listener are judged (same gear as `svcconf`: the severity follows the
//! binding of the listener, `classify`). Values of tokens or passwords are never read into a finding: a finding names
//! the setting (flag name), the file and, at most, a file path.
//!
//! What is *not* done (plan section 1.5): no anonymous request to port 6443, no RBAC/pod inspection (lives in etcd/the API),
//! no K5/K11 hygiene noise, RKE2/MicroK8s later (decision 10.12.2026).

use std::collections::BTreeMap;

use tyrosd_core::rootfs::FsRoot;

use crate::app::SMALL;
use crate::exposure::{yaml_get, Proc};
use crate::svcconf::{Finding, Flaw, Tune};
use crate::Severity;

/// at most this many K3s drop-in files are read
const MAX_DROPINS: usize = 50;

fn is_true(v: &str) -> bool {
    matches!(v.trim().trim_matches(['"', '\'']).to_ascii_lowercase().as_str(), "true" | "yes" | "1" | "on")
}

fn finding(title: &str, flaw: Flaw, tune: Tune, file: Option<String>, detail: String) -> Finding {
    Finding { flaw, tune, title: title.to_string(), file, line: 0, detail }
}

// ---------------------------------------------------------------------------------------------
// Flags

/// `--name=value` / `--name value` / `--name` (= "true") → map name → value; the first argument (program) is skipped,
/// a later occurrence wins. Values are only kept for evaluation, never copied into a finding text.
pub fn flags(args: &[String]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut i = 1;
    while i < args.len() {
        let a = &args[i];
        if let Some(rest) = a.strip_prefix("--") {
            if let Some((k, v)) = rest.split_once('=') {
                out.insert(k.to_string(), v.to_string());
            } else if args.get(i + 1).is_some_and(|n| !n.starts_with('-')) {
                out.insert(rest.to_string(), args[i + 1].clone());
                i += 1;
            } else {
                out.insert(rest.to_string(), "true".into());
            }
        }
        i += 1;
    }
    out
}

/// Arguments of a static pod manifest (`- --authorization-mode=RBAC` lines); other lines are ignored
pub fn manifest_args(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let t = l.trim().strip_prefix("- ")?.trim().trim_matches(['"', '\'']);
            t.starts_with("--").then(|| t.to_string())
        })
        .take(500)
        .collect()
}

/// `ETCD_CLIENT_CERT_AUTH="true"` lines (EnvironmentFile) → `client-cert-auth` = `true`
pub fn env_flags(text: &str, prefix: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for l in text.lines().take(2000) {
        let l = l.trim();
        let l = l.strip_prefix("export ").unwrap_or(l);
        if l.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            if let Some(n) = k.trim().strip_prefix(prefix) {
                out.insert(n.to_ascii_lowercase().replace('_', "-"), v.trim().trim_matches(['"', '\'']).to_string());
            }
        }
    }
    out
}

/// A file that is read from the process's file system first and from the host second (static pod manifests and node
/// files of a control plane that runs as a container: `/proc/<pid>/root` has the image's files, not the host's)
fn read_any(fs: &FsRoot, path: &str) -> Option<String> {
    fs.read_string(path, SMALL).or_else(|| if fs.is_contained() { FsRoot::host("").read_string(path, SMALL) } else { None })
}

fn arg_val(p: &Proc, names: &[&str]) -> Option<String> {
    for (i, a) in p.args.iter().enumerate().skip(1) {
        for n in names {
            if a == n {
                return p.args.get(i + 1).cloned();
            }
            if let Some(v) = a.strip_prefix(&format!("{n}=")) {
                return Some(v.to_string());
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------
// kube-apiserver

/// K2/K3/K4: authorization, anonymous requests, static token files. `f` = flags of the running process (plus manifest)
pub fn kube_apiserver(f: &BTreeMap<String, String>) -> Vec<Finding> {
    let mut out = Vec::new();
    let always = f.get("authorization-mode").is_some_and(|m| m.split(',').any(|x| x.trim().eq_ignore_ascii_case("AlwaysAllow")));
    let anon_explicit_off = f.get("anonymous-auth").is_some_and(|v| !is_true(v));
    if always {
        out.push(finding(
            "Service without password reachable: Kubernetes API server",
            Flaw::NoAuth,
            // anonymous requests still allowed: every request is cluster-admin; otherwise every *authenticated* identity is
            if anon_explicit_off { Tune::Normal } else { Tune::Raise },
            None,
            format!("The API server runs with --authorization-mode=AlwaysAllow{}: every request that is accepted is allowed to do everything in the cluster.\nFix: use --authorization-mode=Node,RBAC (kubeadm default) and restart the API server.", if anon_explicit_off { "" } else { " and anonymous requests are not switched off" }),
        ));
    } else if f.get("anonymous-auth").is_some_and(|v| is_true(v)) {
        out.push(finding(
            "Weak protocol enabled: Kubernetes API server accepts anonymous requests",
            Flaw::Weak(Severity::Info),
            Tune::Normal,
            None,
            "--anonymous-auth=true is set explicitly. With RBAC (the default) anonymous requests only see the public discovery endpoints, but every added ClusterRoleBinding for system:anonymous or system:unauthenticated opens the cluster.\nFix: set --anonymous-auth=false unless a load balancer health check needs it.".into(),
        ));
    }
    if f.contains_key("basic-auth-file") {
        out.push(finding(
            "Weak protocol enabled: Kubernetes API server static password file",
            Flaw::Weak(Severity::Medium),
            Tune::Normal,
            f.get("basic-auth-file").cloned().filter(|p| p.starts_with('/')),
            "--basic-auth-file keeps user names and passwords in clear text on disk (removed in Kubernetes 1.19).\nFix: remove the option and use certificates or OIDC.".into(),
        ));
    }
    if f.contains_key("token-auth-file") {
        out.push(finding(
            "Weak protocol enabled: Kubernetes API server static token file",
            Flaw::Weak(Severity::Low),
            Tune::Normal,
            f.get("token-auth-file").cloned().filter(|p| p.starts_with('/')),
            "--token-auth-file keeps long-lived tokens in clear text on disk; they never expire and cannot be revoked without a restart.\nFix: use short-lived service account tokens, certificates or OIDC.".into(),
        ));
    }
    out
}

/// K1: the old unauthenticated "insecure port" (removed in Kubernetes 1.24; before 1.20 enabled on 127.0.0.1:8080 by default).
/// Evaluated only for a listener on 8080 owned by the API server.
pub fn kube_apiserver_insecure(f: &BTreeMap<String, String>) -> Vec<Finding> {
    if f.get("insecure-port").is_some_and(|v| v.trim() == "0") {
        return Vec::new();
    }
    vec![finding(
        "Service without password reachable: Kubernetes API server insecure port",
        Flaw::NoAuth,
        Tune::Raise,
        None,
        "The API server answers on its insecure port without any authentication or authorization (--insecure-port, default 8080 before Kubernetes 1.20).\nFix: set --insecure-port=0 (the option is gone in Kubernetes 1.24 and later) and restart the API server.".into(),
    )]
}

fn kube_apiserver_flags(p: &Proc, fs: &FsRoot) -> (BTreeMap<String, String>, Option<String>) {
    let mut f = BTreeMap::new();
    let mut file = None;
    let m = "/etc/kubernetes/manifests/kube-apiserver.yaml";
    if let Some(t) = read_any(fs, m) {
        f = flags(&std::iter::once("kube-apiserver".to_string()).chain(manifest_args(&t)).collect::<Vec<_>>());
        file = Some(m.to_string());
    }
    // the process's own command line wins over the manifest
    f.extend(flags(&p.args));
    (f, file)
}

pub(crate) fn kube_apiserver_reader(p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let (f, file) = kube_apiserver_flags(p, fs);
    let mut v = kube_apiserver(&f);
    for x in &mut v {
        if x.file.is_none() {
            x.file = file.clone();
        }
    }
    v
}

pub(crate) fn kube_apiserver_insecure_reader(p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    kube_apiserver_insecure(&kube_apiserver_flags(p, fs).0)
}

// ---------------------------------------------------------------------------------------------
// etcd

/// A systemd unit (and its drop-ins) of the process mentions a word, so the setting probably arrives through
/// `Environment=`/`EnvironmentFile=` – we cannot see it, and a missing flag must not be reported then.
fn unit_mentions(fs: &FsRoot, unit: &str, needles: &[&str]) -> bool {
    if unit.is_empty() || unit.contains('/') {
        return false;
    }
    let mut texts = Vec::new();
    for dir in ["/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"] {
        if let Some(t) = fs.read_string(&format!("{dir}/{unit}"), SMALL) {
            texts.push(t);
        }
        for (n, _) in fs.read_dir(&format!("{dir}/{unit}.d"), 20) {
            if let Some(t) = fs.read_string(&format!("{dir}/{unit}.d/{n}"), SMALL) {
                texts.push(t);
            }
        }
    }
    let all = texts.join("\n").to_ascii_lowercase();
    needles.iter().any(|n| all.contains(&n.to_ascii_lowercase()))
}

/// etcd settings from every source we can read: configuration file < environment file < static manifest < command line
fn etcd_flags(p: &Proc, fs: &FsRoot) -> (BTreeMap<String, String>, Option<String>) {
    let mut f: BTreeMap<String, String> = BTreeMap::new();
    let mut file = None;
    let cfg = arg_val(p, &["--config-file"]).unwrap_or_else(|| "/etc/etcd/etcd.conf.yml".into());
    if let Some(t) = read_any(fs, &cfg) {
        for (key, path) in [
            ("client-cert-auth", "client-transport-security.client-cert-auth"),
            ("peer-client-cert-auth", "peer-transport-security.client-cert-auth"),
            ("auto-tls", "client-transport-security.auto-tls"),
            ("peer-auto-tls", "peer-transport-security.auto-tls"),
        ] {
            if let Some(v) = yaml_get(&t, path) {
                f.insert(key.to_string(), v);
            }
        }
        for key in ["listen-client-urls", "listen-peer-urls"] {
            if let Some(v) = yaml_get(&t, key) {
                f.insert(key.to_string(), v);
            }
        }
        file = Some(cfg);
    }
    for env in ["/etc/default/etcd", "/etc/etcd/etcd.conf", "/etc/sysconfig/etcd"] {
        if let Some(t) = read_any(fs, env) {
            f.extend(env_flags(&t, "ETCD_"));
        }
    }
    let m = "/etc/kubernetes/manifests/etcd.yaml";
    if let Some(t) = read_any(fs, m) {
        f.extend(flags(&std::iter::once("etcd".to_string()).chain(manifest_args(&t)).collect::<Vec<_>>()));
        file = Some(m.to_string());
    }
    f.extend(flags(&p.args));
    (f, file)
}

/// E1/E3 (client port 2379): `f` = merged etcd settings; `unit_hint` = the unit mentions the setting somewhere we cannot read
pub fn etcd_client(f: &BTreeMap<String, String>, unit_hint: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    if !f.get("client-cert-auth").is_some_and(|v| is_true(v)) && !unit_hint {
        out.push(finding(
            "Service without password reachable: etcd",
            Flaw::NoAuth,
            Tune::Raise,
            None,
            "etcd does not require client certificates (--client-cert-auth is not true): everyone who reaches the client port can read and change all data of the cluster, including every Kubernetes Secret.\nFix: set --client-cert-auth=true with --trusted-ca-file, or bind the client port to 127.0.0.1 only, then restart etcd.".into(),
        ));
    }
    if f.get("auto-tls").is_some_and(|v| is_true(v)) {
        out.push(finding(
            "Weak protocol enabled: etcd self-signed auto TLS",
            Flaw::Weak(Severity::Medium),
            Tune::Normal,
            None,
            "--auto-tls=true encrypts with a self-signed certificate that no client verifies and does not check client identities.\nFix: use certificates from your own CA (--cert-file/--key-file/--trusted-ca-file) together with --client-cert-auth=true.".into(),
        ));
    }
    if f.get("listen-client-urls").is_some_and(|u| u.split(',').any(|x| x.trim().starts_with("http://") && !x.contains("127.0.0.1") && !x.contains("localhost") && !x.contains("[::1]"))) {
        out.push(finding(
            "Weak protocol enabled: etcd client traffic in clear text",
            Flaw::Weak(Severity::Medium),
            Tune::Normal,
            None,
            "--listen-client-urls contains an http:// address that is not loopback: data and credentials cross the network unencrypted.\nFix: use https:// addresses with certificates.".into(),
        ));
    }
    out
}

/// E2 (peer port 2380)
pub fn etcd_peer(f: &BTreeMap<String, String>, unit_hint: bool) -> Vec<Finding> {
    if f.get("peer-client-cert-auth").is_some_and(|v| is_true(v)) || unit_hint {
        return Vec::new();
    }
    vec![finding(
        "Service without password reachable: etcd peer port",
        Flaw::NoAuth,
        Tune::Normal,
        None,
        "The etcd peer port does not require client certificates (--peer-client-cert-auth is not true): a foreign host can join the etcd cluster as a member and read all data.\nFix: set --peer-client-cert-auth=true with --peer-trusted-ca-file, restrict port 2380 to the cluster nodes, restart etcd.".into(),
    )]
}

pub(crate) fn etcd_client_reader(p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let (f, file) = etcd_flags(p, fs);
    let hint = unit_mentions(fs, &p.unit, &["client-cert-auth", "client_cert_auth"]);
    let mut v = etcd_client(&f, hint);
    for x in &mut v {
        x.file = file.clone();
    }
    v
}

pub(crate) fn etcd_peer_reader(p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let (f, file) = etcd_flags(p, fs);
    let hint = unit_mentions(fs, &p.unit, &["peer-client-cert-auth", "peer_client_cert_auth"]);
    let mut v = etcd_peer(&f, hint);
    for x in &mut v {
        x.file = file.clone();
    }
    v
}

// ---------------------------------------------------------------------------------------------
// K3s

/// Top-level keys of a K3s `config.yaml`: scalars and lists (`key: [a, b]`, `key:` + `- a` lines); a trailing `+` of the
/// key (append syntax in `config.yaml.d`) is dropped. Nested mappings and anything else are ignored.
pub fn k3s_config(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut cur: Option<String> = None;
    for raw in text.lines().take(5000) {
        let line = raw.trim_end();
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let t = line.trim_start();
        if indent == 0 && !t.starts_with('-') {
            cur = None;
            let Some((k, v)) = t.split_once(':') else { continue };
            let key = k.trim().trim_matches(['"', '\'']).trim_end_matches('+').to_string();
            let v = v.trim();
            let v = match v.find(" #") {
                Some(i) => v[..i].trim(),
                None => v,
            };
            if v.is_empty() {
                cur = Some(key.clone());
                out.entry(key).or_default();
            } else if let Some(inner) = v.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
                let e = out.entry(key).or_default();
                e.extend(inner.split(',').map(|x| x.trim().trim_matches(['"', '\'']).to_string()).filter(|x| !x.is_empty()));
            } else {
                out.entry(key).or_default().push(v.trim_matches(['"', '\'']).to_string());
            }
        } else if t.starts_with('-') {
            // list item of the current key (indented or not)
            if let Some(k) = &cur {
                let item = t.trim_start_matches('-').trim();
                let item = match item.find(" #") {
                    Some(i) => item[..i].trim(),
                    None => item,
                };
                out.entry(k.clone()).or_default().push(item.trim_matches(['"', '\'']).to_string());
            }
        }
    }
    out
}

/// Whole K3s configuration: `config.yaml` then `config.yaml.d/*.yaml|yml` (sorted); scalars: last wins, lists: appended
fn k3s_config_all(p: &Proc, fs: &FsRoot) -> (BTreeMap<String, Vec<String>>, Vec<String>) {
    let main = arg_val(p, &["--config", "-c"]).unwrap_or_else(|| "/etc/rancher/k3s/config.yaml".into());
    let mut files = vec![main.clone()];
    let dir = if main.ends_with("/config.yaml") { format!("{}.d", main) } else { "/etc/rancher/k3s/config.yaml.d".to_string() };
    let mut names: Vec<String> = fs.read_dir(&dir, 500).into_iter().map(|(n, _)| n).filter(|n| n.ends_with(".yaml") || n.ends_with(".yml")).collect();
    names.sort();
    files.extend(names.into_iter().take(MAX_DROPINS).map(|n| format!("{dir}/{n}")));
    let mut all: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut used = Vec::new();
    for f in files {
        if let Some(t) = read_any(fs, &f) {
            used.push(f);
            for (k, v) in k3s_config(&t) {
                all.entry(k).or_default().extend(v);
            }
        }
    }
    (all, used)
}

/// Values of the repeatable option `key` (command line `--kubelet-arg=x` / `--kubelet-arg x`, and configuration file) as
/// pseudo flags `--x`
fn k3s_pass_through(p: &Proc, cfg: &BTreeMap<String, Vec<String>>, key: &str) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for (i, a) in p.args.iter().enumerate().skip(1) {
        if let Some(x) = a.strip_prefix(&format!("--{key}=")) {
            v.push(x.to_string());
        } else if a == &format!("--{key}") {
            if let Some(x) = p.args.get(i + 1) {
                v.push(x.clone());
            }
        }
    }
    if let Some(c) = cfg.get(key) {
        v.extend(c.iter().cloned());
    }
    v.into_iter().map(|x| format!("--{}", x.trim_start_matches('-'))).collect()
}

pub(crate) fn k3s_api_reader(p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let (cfg, used) = k3s_config_all(p, fs);
    let args = k3s_pass_through(p, &cfg, "kube-apiserver-arg");
    let mut v = kube_apiserver(&flags(&std::iter::once("kube-apiserver".to_string()).chain(args).collect::<Vec<_>>()));
    let file = used.first().cloned();
    for x in &mut v {
        x.title = x.title.replace("Kubernetes API server", "K3s API server");
        x.file = file.clone();
        x.detail = x.detail.replace("--authorization-mode=Node,RBAC (kubeadm default)", "authorization-mode=Node,RBAC (K3s default)").replace("--authorization-mode=AlwaysAllow", "kube-apiserver-arg 'authorization-mode=AlwaysAllow'");
    }
    v
}

pub(crate) fn k3s_kubelet_reader(p: &Proc, fs: &FsRoot) -> Vec<Finding> {
    let (cfg, used) = k3s_config_all(p, fs);
    let mut args = vec!["kubelet".to_string()];
    args.extend(k3s_pass_through(p, &cfg, "kubelet-arg"));
    let file = used.first().cloned();
    let mut v = crate::svcconf::kubelet("", &args);
    for x in &mut v {
        x.title = x.title.replace(": kubelet", ": K3s kubelet");
        x.file = file.clone();
        if let Some(i) = x.detail.find("\nFix:") {
            x.detail.truncate(i);
            x.detail.push_str("\nFix: remove the kubelet-arg entries 'anonymous-auth=true' / 'authorization-mode=AlwaysAllow' from the K3s configuration and restart k3s.");
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exposure::{Bound, Scope};
    use crate::svcconf::{analyze, classify};

    fn s(a: &[&str]) -> Vec<String> {
        a.iter().map(|x| x.to_string()).collect()
    }
    fn f(a: &[&str]) -> BTreeMap<String, String> {
        flags(&s(a))
    }

    // kube-apiserver arguments of a kubeadm 1.31 control plane (static pod manifest, `kubeadm init` default)
    const KUBEADM_API: &[&str] = &[
        "kube-apiserver", "--advertise-address=10.0.0.5", "--allow-privileged=true", "--authorization-mode=Node,RBAC", "--client-ca-file=/etc/kubernetes/pki/ca.crt",
        "--enable-admission-plugins=NodeRestriction", "--enable-bootstrap-token-auth=true", "--etcd-servers=https://127.0.0.1:2379", "--secure-port=6443",
        "--service-account-issuer=https://kubernetes.default.svc.cluster.local", "--tls-cert-file=/etc/kubernetes/pki/apiserver.crt",
    ];

    #[test]
    fn flags_forms() {
        let m = f(&["x", "--a=1", "--b", "2", "--c", "--d=", "--e", "--f=x=y"]);
        assert_eq!(m["a"], "1");
        assert_eq!(m["b"], "2");
        assert_eq!(m["c"], "true");
        assert_eq!(m["d"], "");
        assert_eq!(m["e"], "true");
        assert_eq!(m["f"], "x=y");
        assert!(flags(&[]).is_empty());
        // the program name is skipped even when it looks like a flag
        assert!(flags(&s(&["--a=1"])).is_empty());
    }

    #[test]
    fn apiserver_kubeadm_default_is_silent() {
        assert!(kube_apiserver(&f(KUBEADM_API)).is_empty());
        // no flag at all (cut command line): silent, not guessed
        assert!(kube_apiserver(&f(&["kube-apiserver"])).is_empty());
        assert!(kube_apiserver(&f(&[])).is_empty());
        // RBAC only, Webhook, Node: fine
        for m in ["RBAC", "Node,RBAC", "Webhook", "Node,Webhook", "ABAC,RBAC"] {
            assert!(kube_apiserver(&f(&["k", &format!("--authorization-mode={m}")])).is_empty(), "{m}");
        }
    }

    #[test]
    fn apiserver_always_allow_and_anonymous() {
        let v = kube_apiserver(&f(&["kube-apiserver", "--authorization-mode=AlwaysAllow", "--secure-port=6443"]));
        assert_eq!(v.len(), 1);
        assert_eq!((v[0].flaw, v[0].tune), (Flaw::NoAuth, Tune::Raise));
        // spelled in a list, with spaces, other case
        let v = kube_apiserver(&f(&["k", "--authorization-mode=Node, alwaysallow"]));
        assert_eq!(v.len(), 1);
        // anonymous switched off: authenticated identities only → Normal
        let v = kube_apiserver(&f(&["k", "--authorization-mode=AlwaysAllow", "--anonymous-auth=false"]));
        assert_eq!(v[0].tune, Tune::Normal);
        // RBAC + explicit anonymous-auth=true: information only, never an alert
        let v = kube_apiserver(&f(&["k", "--authorization-mode=Node,RBAC", "--anonymous-auth=true"]));
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].flaw, Flaw::Weak(Severity::Info));
        assert_eq!(classify(v[0].flaw, Scope::Public, true, v[0].tune), Some(Severity::Info));
        // anonymous-auth missing: nothing (kubeadm default)
        assert!(kube_apiserver(&f(&["k", "--authorization-mode=Node,RBAC"])).is_empty());
    }

    #[test]
    fn apiserver_static_credential_files() {
        let v = kube_apiserver(&f(&["k", "--authorization-mode=RBAC", "--token-auth-file=/etc/kubernetes/tokens.csv", "--basic-auth-file=/etc/kubernetes/users.csv"]));
        assert_eq!(v.len(), 2);
        assert!(v.iter().any(|x| x.flaw == Flaw::Weak(Severity::Low) && x.file.as_deref() == Some("/etc/kubernetes/tokens.csv")));
        assert!(v.iter().any(|x| x.flaw == Flaw::Weak(Severity::Medium)));
        // the file content is never part of a text
        assert!(v.iter().all(|x| !x.detail.contains("tokens.csv,")));
        // weak findings never above medium on a public listener
        assert!(v.iter().all(|x| classify(x.flaw, Scope::Public, false, x.tune).unwrap() <= Severity::Medium));
    }

    #[test]
    fn insecure_port() {
        assert_eq!(kube_apiserver_insecure(&f(&["k", "--insecure-port=8080"])).len(), 1);
        assert_eq!(kube_apiserver_insecure(&f(&["k"])).len(), 1, "before 1.20 the default is 8080 – the listener exists");
        assert!(kube_apiserver_insecure(&f(&["k", "--insecure-port=0"])).is_empty());
        assert!(kube_apiserver_insecure(&f(&["k", "--insecure-port", "0"])).is_empty());
        let v = kube_apiserver_insecure(&f(&["k", "--insecure-bind-address=0.0.0.0"]));
        assert_eq!(classify(v[0].flaw, Scope::Public, false, v[0].tune), Some(Severity::High));
        // localhost only: low, and only for root
        assert_eq!(classify(v[0].flaw, Scope::Loopback, true, v[0].tune), Some(Severity::Low));
        assert_eq!(classify(v[0].flaw, Scope::Loopback, false, v[0].tune), None);
    }

    #[test]
    fn etcd_client_and_peer() {
        // kubeadm etcd default
        let kubeadm = f(&["etcd", "--advertise-client-urls=https://10.0.0.5:2379", "--cert-file=/etc/kubernetes/pki/etcd/server.crt", "--client-cert-auth=true", "--listen-client-urls=https://127.0.0.1:2379,https://10.0.0.5:2379", "--listen-peer-urls=https://10.0.0.5:2380", "--peer-client-cert-auth=true", "--snapshot-count=10000"]);
        assert!(etcd_client(&kubeadm, false).is_empty());
        assert!(etcd_peer(&kubeadm, false).is_empty());
        let open = f(&["etcd", "--listen-client-urls=https://0.0.0.0:2379"]);
        let v = etcd_client(&open, false);
        assert_eq!(v.len(), 1);
        assert_eq!((v[0].flaw, v[0].tune), (Flaw::NoAuth, Tune::Raise));
        assert_eq!(classify(v[0].flaw, Scope::Public, true, v[0].tune), Some(Severity::High));
        assert_eq!(classify(v[0].flaw, Scope::Private, false, v[0].tune), Some(Severity::High));
        // loopback, not root: nothing (plan test 3)
        assert_eq!(classify(v[0].flaw, Scope::Loopback, false, v[0].tune), None);
        // explicit false / value spelled differently
        assert_eq!(etcd_client(&f(&["etcd", "--client-cert-auth=false"]), false).len(), 1);
        assert!(etcd_client(&f(&["etcd", "--client-cert-auth"]), false).is_empty(), "bare flag = true");
        // the unit mentions the setting (EnvironmentFile): do not guess
        assert!(etcd_client(&open, true).is_empty());
        assert!(etcd_peer(&open, true).is_empty());
        // peer: public high, private medium
        let p = etcd_peer(&open, false);
        assert_eq!(classify(p[0].flaw, Scope::Public, true, p[0].tune), Some(Severity::High));
        assert_eq!(classify(p[0].flaw, Scope::Private, true, p[0].tune), Some(Severity::Medium));
    }

    #[test]
    fn etcd_auto_tls_and_clear_text() {
        let v = etcd_client(&f(&["etcd", "--client-cert-auth=true", "--auto-tls=true", "--listen-client-urls=http://10.0.0.5:2379"]), false);
        assert_eq!(v.len(), 2);
        assert!(v.iter().all(|x| matches!(x.flaw, Flaw::Weak(Severity::Medium))));
        // http on loopback is fine
        assert!(etcd_client(&f(&["etcd", "--client-cert-auth=true", "--listen-client-urls=http://127.0.0.1:2379"]), false).is_empty());
        assert!(etcd_client(&f(&["etcd", "--client-cert-auth=true", "--auto-tls=false"]), false).is_empty());
    }

    #[test]
    fn etcd_env_file_and_yaml() {
        let e = env_flags("# comment\nETCD_CLIENT_CERT_AUTH=\"true\"\nETCD_PEER_CLIENT_CERT_AUTH=false\nexport ETCD_AUTO_TLS=true\nOTHER=1\n", "ETCD_");
        assert_eq!(e["client-cert-auth"], "true");
        assert_eq!(e["peer-client-cert-auth"], "false");
        assert_eq!(e["auto-tls"], "true");
        assert!(!e.contains_key("other"));
        let y = "name: n1\nclient-transport-security:\n  cert-file: /x\n  client-cert-auth: true\npeer-transport-security:\n  client-cert-auth: false\n";
        assert!(yaml_get(y, "client-transport-security.client-cert-auth").is_some_and(|v| is_true(&v)));
        assert!(!yaml_get(y, "peer-transport-security.client-cert-auth").is_some_and(|v| is_true(&v)));
    }

    #[test]
    fn manifest_arguments() {
        let m = "spec:\n  containers:\n  - command: \n    - kube-apiserver\n    - --authorization-mode=AlwaysAllow\n    - \"--insecure-port=0\"\n    - --anonymous-auth\n    image: registry.k8s.io/kube-apiserver:v1.31.0\n"; // guard:ok
        let a = manifest_args(m);
        assert_eq!(a, vec!["--authorization-mode=AlwaysAllow", "--insecure-port=0", "--anonymous-auth"]);
        assert!(manifest_args("").is_empty());
        assert!(manifest_args("\u{0}\u{0}garbage - -- -\n").is_empty());
    }

    #[test]
    fn k3s_config_parser() {
        let t = "write-kubeconfig-mode: \"0644\"\ntoken: SECRET-TOKEN-VALUE # note\nkubelet-arg:\n  - \"anonymous-auth=true\"\n  - authorization-mode=AlwaysAllow\nkube-apiserver-arg: [\"authorization-mode=AlwaysAllow\", 'x=y']\ndisable:\n- traefik\n- servicelb\nnode-label:\n  nested: ignored\n";
        let c = k3s_config(t);
        assert_eq!(c["write-kubeconfig-mode"], vec!["0644"]);
        assert_eq!(c["kubelet-arg"], vec!["anonymous-auth=true", "authorization-mode=AlwaysAllow"]);
        assert_eq!(c["kube-apiserver-arg"], vec!["authorization-mode=AlwaysAllow", "x=y"]);
        assert_eq!(c["disable"], vec!["traefik", "servicelb"]);
        assert_eq!(c["token"], vec!["SECRET-TOKEN-VALUE"]);
        // append syntax
        let c = k3s_config("kubelet-arg+:\n  - a=b\n");
        assert_eq!(c["kubelet-arg"], vec!["a=b"]);
        // garbage and empty
        assert!(k3s_config("").is_empty());
        let _ = k3s_config("\u{0}\u{1}:::\n- - -\n[\n");
    }

    // ----- through `analyze` with a listener and a fixture file system -----

    fn bound(comm: &str, args: &[&str], addr: &str, port: u16, scope: Scope, uid: u32) -> Bound {
        Bound {
            proc: Proc { pid: 7, comm: comm.into(), exe: format!("/usr/local/bin/{comm}"), args: args.iter().map(|x| x.to_string()).collect(), uid, ..Default::default() },
            addr: addr.into(),
            port,
            inner_port: port,
            scope,
        }
    }
    fn run(root: &std::path::Path, b: Vec<Bound>) -> Vec<crate::exposure::Hit> {
        let r = root.to_string_lossy().into_owned();
        analyze(&b, &|_| Some(FsRoot::host(&r))).0
    }

    #[test]
    fn analyze_kube_apiserver() {
        let d = tempfile::tempdir().unwrap();
        let std_args: Vec<&str> = KUBEADM_API.to_vec();
        assert!(run(d.path(), vec![bound("kube-apiserver", &std_args, "0.0.0.0", 6443, Scope::Public, 0)]).is_empty(), "kubeadm default: zero findings (null line)");
        let h = run(d.path(), vec![bound("kube-apiserver", &["kube-apiserver", "--authorization-mode=AlwaysAllow"], "0.0.0.0", 6443, Scope::Public, 0)]);
        assert_eq!(h.len(), 1);
        assert_eq!((h[0].check, h[0].severity), ("service_no_auth", Severity::High));
        assert_eq!(h[0].title, "Service without password reachable: Kubernetes API server (0.0.0.0:6443)");
        // private network: still high (Raise)
        let h = run(d.path(), vec![bound("kube-apiserver", &["kube-apiserver", "--authorization-mode=AlwaysAllow"], "10.0.0.5", 6443, Scope::Private, 0)]);
        assert_eq!(h[0].severity, Severity::High);
        // loopback (kind/minikube-docker): only root, only low
        let h = run(d.path(), vec![bound("kube-apiserver", &["kube-apiserver", "--authorization-mode=AlwaysAllow"], "127.0.0.1", 41234, Scope::Loopback, 0)]);
        assert_eq!(h[0].severity, Severity::Low);
        assert!(run(d.path(), vec![bound("kube-apiserver", &["kube-apiserver", "--authorization-mode=AlwaysAllow"], "127.0.0.1", 41234, Scope::Loopback, 1000)]).is_empty());
        // minikube with --driver=none: RBAC, node IP → nothing
        assert!(run(d.path(), vec![bound("kube-apiserver", &["kube-apiserver", "--authorization-mode=Node,RBAC", "--secure-port=8443"], "192.168.49.2", 8443, Scope::Private, 0)]).is_empty());
        // insecure port on 8080 (old cluster, loopback, root) → low; with public bind → high
        let h = run(d.path(), vec![bound("kube-apiserver", &["kube-apiserver", "--authorization-mode=Node,RBAC"], "127.0.0.1", 8080, Scope::Loopback, 0)]);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].severity, Severity::Low);
        let h = run(d.path(), vec![bound("kube-apiserver", &["kube-apiserver", "--insecure-bind-address=0.0.0.0"], "0.0.0.0", 8080, Scope::Public, 0)]);
        assert_eq!(h[0].severity, Severity::High);
        assert!(run(d.path(), vec![bound("kube-apiserver", &["kube-apiserver", "--insecure-port=0"], "0.0.0.0", 8080, Scope::Public, 0)]).is_empty());
    }

    #[test]
    fn analyze_manifest_fallback_when_the_command_line_is_cut() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("etc/kubernetes/manifests")).unwrap();
        std::fs::write(d.path().join("etc/kubernetes/manifests/kube-apiserver.yaml"), "spec:\n  containers:\n  - command: \n    - kube-apiserver\n    - --authorization-mode=AlwaysAllow\n").unwrap(); // guard:ok
        let h = run(d.path(), vec![bound("kube-apiserver", &["kube-apiserver"], "0.0.0.0", 6443, Scope::Public, 0)]);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].path.as_deref(), Some("/etc/kubernetes/manifests/kube-apiserver.yaml"));
        // the command line wins over the manifest
        let h = run(d.path(), vec![bound("kube-apiserver", &["kube-apiserver", "--authorization-mode=Node,RBAC"], "0.0.0.0", 6443, Scope::Public, 0)]);
        assert!(h.is_empty());
        // damaged manifest: ignored
        std::fs::write(d.path().join("etc/kubernetes/manifests/kube-apiserver.yaml"), vec![0u8, 255, 1, 2, 3]).unwrap();
        assert!(run(d.path(), vec![bound("kube-apiserver", &["kube-apiserver", "--authorization-mode=Node,RBAC"], "0.0.0.0", 6443, Scope::Public, 0)]).is_empty());
    }

    #[test]
    fn analyze_etcd() {
        let d = tempfile::tempdir().unwrap();
        let ok = ["etcd", "--client-cert-auth=true", "--peer-client-cert-auth=true"];
        assert!(run(d.path(), vec![bound("etcd", &ok, "0.0.0.0", 2379, Scope::Public, 0), bound("etcd", &ok, "0.0.0.0", 2380, Scope::Public, 0)]).is_empty());
        let h = run(d.path(), vec![bound("etcd", &["etcd"], "0.0.0.0", 2379, Scope::Public, 0)]);
        assert_eq!(h.len(), 1);
        assert_eq!((h[0].check, h[0].severity), ("service_no_auth", Severity::High));
        assert_eq!(h[0].title, "Service without password reachable: etcd (0.0.0.0:2379)");
        let h = run(d.path(), vec![bound("etcd", &["etcd"], "10.0.0.5", 2380, Scope::Private, 0)]);
        assert_eq!(h[0].severity, Severity::Medium);
        // loopback single-node etcd without TLS: not an alert (not root: nothing)
        assert!(run(d.path(), vec![bound("etcd", &["etcd"], "127.0.0.1", 2379, Scope::Loopback, 999)]).is_empty());
        // etcd.conf.yml with nested client-cert-auth: silent
        std::fs::create_dir_all(d.path().join("etc/etcd")).unwrap();
        std::fs::write(d.path().join("etc/etcd/etcd.conf.yml"), "client-transport-security:\n  client-cert-auth: true\n").unwrap();
        assert!(run(d.path(), vec![bound("etcd", &["etcd"], "0.0.0.0", 2379, Scope::Public, 0)]).is_empty());
        // EnvironmentFile on the host
        std::fs::remove_file(d.path().join("etc/etcd/etcd.conf.yml")).unwrap();
        std::fs::create_dir_all(d.path().join("etc/default")).unwrap();
        std::fs::write(d.path().join("etc/default/etcd"), "ETCD_CLIENT_CERT_AUTH=true\n").unwrap();
        assert!(run(d.path(), vec![bound("etcd", &["etcd"], "0.0.0.0", 2379, Scope::Public, 0)]).is_empty());
        // unit file mentions the setting somewhere unreadable (Environment=…): no guess
        std::fs::remove_file(d.path().join("etc/default/etcd")).unwrap();
        std::fs::create_dir_all(d.path().join("etc/systemd/system")).unwrap();
        std::fs::write(d.path().join("etc/systemd/system/etcd.service"), "[Service]\nEnvironment=ETCD_CLIENT_CERT_AUTH=true\nExecStart=/usr/bin/etcd\n").unwrap();
        let mut b = bound("etcd", &["etcd"], "0.0.0.0", 2379, Scope::Public, 0);
        b.proc.unit = "etcd.service".into();
        assert!(run(d.path(), vec![b]).is_empty());
    }

    #[test]
    fn analyze_k3s() {
        let d = tempfile::tempdir().unwrap();
        // K3s default: no config file at all
        for comm in ["k3s-server", "k3s", "k3s-agent"] {
            assert!(run(d.path(), vec![bound(comm, &["/usr/local/bin/k3s", "server"], "0.0.0.0", 6443, Scope::Public, 0), bound(comm, &["/usr/local/bin/k3s", "server"], "0.0.0.0", 10250, Scope::Public, 0)]).is_empty(), "{comm}");
        }
        std::fs::create_dir_all(d.path().join("etc/rancher/k3s/config.yaml.d")).unwrap();
        std::fs::write(d.path().join("etc/rancher/k3s/config.yaml"), "write-kubeconfig-mode: \"0644\"\ntoken: s3cr3t-value\nkubelet-arg:\n  - \"anonymous-auth=true\"\n  - \"authorization-mode=AlwaysAllow\"\n").unwrap();
        let h = run(d.path(), vec![bound("k3s-server", &["/usr/local/bin/k3s", "server"], "0.0.0.0", 10250, Scope::Public, 0)]);
        assert_eq!(h.len(), 1);
        assert_eq!((h[0].check, h[0].severity), ("service_no_auth", Severity::High));
        assert_eq!(h[0].title, "Service without password reachable: K3s kubelet (0.0.0.0:10250)");
        assert_eq!(h[0].path.as_deref(), Some("/etc/rancher/k3s/config.yaml"));
        assert!(!h[0].detail.contains("s3cr3t"), "token never in a text");
        assert!(!h[0].title.contains("s3cr3t"));
        // drop-in with kube-apiserver-arg
        std::fs::write(d.path().join("etc/rancher/k3s/config.yaml.d/10-api.yaml"), "kube-apiserver-arg:\n  - authorization-mode=AlwaysAllow\n").unwrap();
        let h = run(d.path(), vec![bound("k3s-server", &["/usr/local/bin/k3s", "server"], "0.0.0.0", 6443, Scope::Public, 0)]);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].title, "Service without password reachable: K3s API server (0.0.0.0:6443)");
        // the same through the command line (Alpine/OpenRC `command_args`)
        std::fs::remove_file(d.path().join("etc/rancher/k3s/config.yaml.d/10-api.yaml")).unwrap();
        std::fs::remove_file(d.path().join("etc/rancher/k3s/config.yaml")).unwrap();
        let h = run(d.path(), vec![bound("k3s-server", &["/usr/local/bin/k3s", "server", "--kube-apiserver-arg=authorization-mode=AlwaysAllow"], "0.0.0.0", 6443, Scope::Public, 0)]);
        assert_eq!(h.len(), 1);
        let h = run(d.path(), vec![bound("k3s-server", &["/usr/local/bin/k3s", "server", "--kubelet-arg", "anonymous-auth=true"], "0.0.0.0", 10250, Scope::Public, 0)]);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].severity, Severity::High);
        // an unrelated listener of the k3s process (supervisor port 6444, metrics 10249): not judged
        assert!(run(d.path(), vec![bound("k3s-server", &["/usr/local/bin/k3s", "server", "--kubelet-arg", "anonymous-auth=true"], "0.0.0.0", 10249, Scope::Public, 0)]).is_empty());
        // the existing kubelet reader is untouched: comm kubelet with 10250 still judged by the old rule
        let h = run(d.path(), vec![bound("kubelet", &["kubelet", "--anonymous-auth=true"], "0.0.0.0", 10250, Scope::Public, 0)]);
        assert_eq!(h[0].title, "Service without password reachable: kubelet (0.0.0.0:10250)");
    }

    #[test]
    fn hard_cases_do_not_panic() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("etc/rancher/k3s")).unwrap();
        std::fs::write(d.path().join("etc/rancher/k3s/config.yaml"), vec![0xffu8; 100_000]).unwrap();
        let big = "kubelet-arg:\n".to_string() + &"  - a=b\n".repeat(200_000);
        std::fs::write(d.path().join("etc/rancher/k3s/config.yaml.d.big"), big).unwrap();
        assert!(run(d.path(), vec![bound("k3s-server", &["k3s", "server"], "0.0.0.0", 10250, Scope::Public, 0)]).is_empty());
        // a directory in place of the file, a FIFO is skipped by the file reader (tested for FsRoot elsewhere)
        std::fs::create_dir_all(d.path().join("etc/kubernetes/manifests/kube-apiserver.yaml")).unwrap();
        assert!(run(d.path(), vec![bound("kube-apiserver", &["kube-apiserver", "--authorization-mode=Node,RBAC"], "0.0.0.0", 6443, Scope::Public, 0)]).is_empty());
    }
}
