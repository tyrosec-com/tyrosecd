//! Plan B6 / T2-B and T3 (inventory): CI agents and overlay VPN agents on the host – **read only**.
//!
//! What it looks at: the process list (`/proc/<pid>/{comm,cmdline,exe,cwd}`, never `environ`, at most 4096 entries and 250 ms),
//! the configuration files of the agents (mode via `symlink_metadata`; `config.toml` of the GitLab Runner is read, but only
//! key names are evaluated – a `token = …` line never reaches a text) and the workspace folder (`stat` only).
//! It never starts an agent tool, never connects to a CI server, never opens a credential file.
//!
//! Findings (all with existing or new check names, never an alert):
//! - `ci_runner_present` / `overlay_agent_present` (info): the agent runs here – the inventory for hosts where the agent was
//!   already running before tyrosec was installed (no "new" event for them)
//! - `ci_runner_root` (medium, hardening): the agent process runs as root
//! - `service_weak_protocol` (low/medium): GitLab Runner with `privileged = true`, a container socket in `volumes`, host
//!   network / strong capabilities, or shell jobs as root
//! - `secret_file_readable` (medium) / `private_key_readable` (high): agent registration/credential files readable by all
//! - `ci_workspace_writable` (medium, hardening): build folder writable for all users without sticky bit

use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};

use crate::exposure::Hit;
use crate::{Category, Ctx, Severity};

/// The recognition lists of the real-time detection, included as the very same source (no second copy that could drift)
#[path = "../../detect/src/overlay.rs"]
mod overlay;
#[path = "../../detect/src/runners.rs"]
mod runners;

const MAX_PROCS: usize = 4096;
const BUDGET: Duration = Duration::from_millis(250);

#[derive(Clone, Debug, PartialEq)]
pub struct Agent {
    /// `ci` or `overlay`
    pub class: &'static str,
    pub id: &'static str,
    pub name: &'static str,
    pub pid: i32,
    pub uid: u32,
    pub exe: String,
    pub cwd: String,
    pub args: Vec<String>,
}

fn base(s: &str) -> &str {
    s.trim_end_matches(" (deleted)").rsplit('/').next().unwrap_or(s)
}

/// only these program names are read further (every other process costs one small read of `comm`)
fn candidate(comm: &str) -> bool {
    ["gitlab-runner", "drone", "woodpecker", "act_runner", "buildkite", "circleci", "Runner.", "Agent.", "java", "tailscaled", "zerotier", "netbird", "nebula", "headscale"].iter().any(|p| comm.starts_with(p))
}

/// Agents running now. `proc_root` is `/proc` (tests: a fake tree). Unreadable entries are skipped silently.
pub fn running(proc_root: &str) -> Vec<Agent> {
    use std::io::Read;
    let t0 = Instant::now();
    let mut out: Vec<Agent> = Vec::new();
    let Ok(rd) = std::fs::read_dir(proc_root) else { return out };
    for e in rd.flatten().take(MAX_PROCS * 2) {
        if t0.elapsed() > BUDGET || out.len() >= 200 {
            break;
        }
        let name = e.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.parse::<i32>().ok()) else { continue };
        let dir = e.path();
        let comm = std::fs::read_to_string(dir.join("comm")).unwrap_or_default().trim().to_string();
        if !candidate(&comm) {
            continue;
        }
        let mut buf = Vec::new();
        if std::fs::File::open(dir.join("cmdline")).ok().and_then(|f| f.take(4096).read_to_end(&mut buf).ok()).is_none() {
            continue;
        }
        let args: Vec<String> = buf.split(|b| *b == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).chars().take(512).collect()).collect();
        let cmdline = args.join(" ");
        let exe = std::fs::read_link(dir.join("exe")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        let uid = std::fs::metadata(&dir).map(|m| m.uid()).unwrap_or(u32::MAX);
        let cwd = std::fs::read_link(dir.join("cwd")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        let mk = |class, id, name| Agent { class, id, name, pid, uid, exe: exe.clone(), cwd: cwd.clone(), args: args.clone() };
        // GitHub Actions runner: the listener (the worker is its job process)
        if comm == "Runner.Listener" || base(&exe) == "Runner.Listener" {
            out.push(mk("ci", "github", "GitHub Actions runner"));
        } else if let Some(k) = runners::kind_of(&comm, &exe, &cmdline) {
            out.push(mk("ci", k.id, k.name));
        } else if let Some(o) = overlay::kind_of(&comm, &exe, &cmdline) {
            out.push(mk("overlay", o.id, o.name));
        }
    }
    // one entry per (program, user): worker processes of the same agent are not repeated
    out.sort_by(|a, b| (a.id, &a.exe, a.uid, a.pid).cmp(&(b.id, &b.exe, b.uid, b.pid)));
    out.dedup_by(|a, b| a.id == b.id && a.exe == b.exe && a.uid == b.uid);
    out
}

/// `/etc/passwd` → (name, home) of a uid
fn account(passwd: &str, uid: u32) -> Option<(String, String)> {
    passwd.lines().filter(|l| !l.starts_with('#')).find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 6 && f[2].parse::<u32>().ok() == Some(uid)).then(|| (f[0].to_string(), f[5].to_string()))
    })
}

// ---------------------------------------------------------------------------------------------
// GitLab Runner config.toml (key names only)

#[derive(Debug, Default, PartialEq)]
pub struct GitlabConf {
    /// `[runners.docker] privileged = true`
    pub privileged: Option<usize>,
    /// `volumes` mention a container socket
    pub socket: Option<usize>,
    /// `network_mode = "host"`
    pub host_net: Option<usize>,
    /// `cap_add` with SYS_ADMIN/ALL
    pub strong_cap: Option<usize>,
    /// at least one `executor = "shell"` runner
    pub shell: Option<usize>,
}

/// Evaluates the keys of a GitLab Runner `config.toml`; values (tokens, registration data) are never copied anywhere
pub fn gitlab_conf(text: &str) -> GitlabConf {
    let mut c = GitlabConf::default();
    let mut section = String::new();
    let lines: Vec<&str> = text.lines().take(20_000).collect();
    let mut i = 0;
    while i < lines.len() {
        let no = i + 1;
        let t = lines[i].trim();
        i += 1;
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with('[') {
            section = t.trim_matches(|c| c == '[' || c == ']').trim().to_ascii_lowercase();
            continue;
        }
        let Some((k, v)) = t.split_once('=') else { continue };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().to_string());
        let mut value = v.clone();
        // multi-line array
        if v.starts_with('[') && !v.contains(']') {
            let mut n = 0;
            while i < lines.len() && n < 100 {
                value.push(' ');
                value.push_str(lines[i].trim());
                let end = lines[i].contains(']');
                i += 1;
                n += 1;
                if end {
                    break;
                }
            }
        }
        let low = value.to_ascii_lowercase();
        match (section.as_str(), k.as_str()) {
            ("runners.docker", "privileged") if low.trim() == "true" => c.privileged = c.privileged.or(Some(no)),
            ("runners.docker", "volumes") if low.contains("docker.sock") || low.contains("podman.sock") || low.contains("containerd.sock") => c.socket = c.socket.or(Some(no)),
            ("runners.docker", "network_mode") if low.contains("\"host\"") => c.host_net = c.host_net.or(Some(no)),
            ("runners.docker", "cap_add") if low.contains("sys_admin") || low.contains("\"all\"") => c.strong_cap = c.strong_cap.or(Some(no)),
            ("runners", "executor") if low.contains("\"shell\"") => c.shell = c.shell.or(Some(no)),
            _ => {}
        }
    }
    c
}

// ---------------------------------------------------------------------------------------------
// Files

/// mode/owner of a plain file that other users can read (symlinks are not followed, nothing is opened); every parent folder
/// must be traversable for others
fn others_read(prefix: &str, logical: &str) -> Option<(u32, u32, u32)> {
    let m = std::fs::symlink_metadata(format!("{prefix}{logical}")).ok()?;
    if !m.file_type().is_file() || m.mode() & 0o004 == 0 {
        return None;
    }
    let mut dir = logical;
    while let Some((parent, _)) = dir.rsplit_once('/') {
        let d = if parent.is_empty() { "/" } else { parent };
        let pm = std::fs::metadata(format!("{prefix}{d}")).ok()?;
        if !pm.is_dir() || pm.mode() & 0o001 == 0 {
            return None;
        }
        if parent.is_empty() {
            break;
        }
        dir = parent;
    }
    Some((m.mode(), m.uid(), m.gid()))
}

/// folder writable for everybody without the sticky bit
fn open_workspace(prefix: &str, logical: &str) -> Option<u32> {
    let m = std::fs::symlink_metadata(format!("{prefix}{logical}")).ok()?;
    (m.file_type().is_dir() && m.mode() & 0o002 != 0 && m.mode() & 0o1000 == 0).then_some(m.mode())
}

fn mode_str(m: u32) -> String {
    format!("{:04o}", m & 0o7777)
}

fn arg_val(a: &Agent, names: &[&str]) -> Option<String> {
    for (i, x) in a.args.iter().enumerate().skip(1) {
        for n in names {
            if x == n {
                return a.args.get(i + 1).cloned();
            }
            if let Some(v) = x.strip_prefix(&format!("{n}=")) {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// Folders of an agent installation from its program path and working folder
fn agent_dirs(a: &Agent) -> Vec<String> {
    let mut v = Vec::new();
    if a.cwd.starts_with('/') && a.cwd != "/" {
        v.push(a.cwd.trim_end_matches('/').to_string());
    }
    // GitHub runner: `<root>/bin/Runner.Listener`
    if let Some((dir, _)) = a.exe.trim_end_matches(" (deleted)").rsplit_once('/') {
        if let Some(root) = dir.strip_suffix("/bin") {
            v.push(root.to_string());
        }
    }
    v.sort();
    v.dedup();
    v
}

fn hit(check: &'static str, severity: Severity, title: String, path: Option<String>, detail: String) -> Hit {
    Hit { check, severity, title, path, detail }
}

/// The pure evaluation (tests): agents running now, `prefix` = root of the file system, `passwd` = its `/etc/passwd`
pub fn analyze(agents: &[Agent], prefix: &str, passwd: &str) -> (Vec<Hit>, Vec<(&'static str, usize)>) {
    let mut hits: Vec<Hit> = Vec::new();
    let mut files: Vec<(String, bool)> = Vec::new(); // (logical path, is key)
    let mut workspaces: Vec<String> = Vec::new();
    let mut gitlab_files: Vec<String> = vec!["/etc/gitlab-runner/config.toml".into()];
    let mut gitlab_root = false;
    for a in agents {
        let (user, home) = account(passwd, a.uid).unwrap_or_else(|| (format!("uid {}", a.uid), String::new()));
        let who = format!("running as {user} (uid {})", a.uid);
        let dirs = agent_dirs(a);
        if a.class == "overlay" {
            hits.push(hit(
                "overlay_agent_present",
                Severity::Info,
                format!("Overlay VPN agent running: {}", a.name),
                None,
                format!("Program: {}\n{who}\nOverlay VPN agents connect this server to a private network that runs past your firewall. Information only – mark it as known in the dashboard if you set it up.{}", a.exe, if overlay::outside_packages(&a.exe) { "\nThe program lies outside the package folders." } else { "" }),
            ));
            continue;
        }
        hits.push(hit(
            "ci_runner_present",
            Severity::Info,
            format!("CI agent running: {}", a.name),
            None,
            format!("Program: {}\n{who}\nWorking folder: {}\nA CI agent runs commands from a code repository or CI server on this host. Information only – nobody should be able to push code into the projects it serves unless you trust them.", a.exe, if a.cwd.is_empty() { "unknown" } else { &a.cwd }),
        ));
        // C5: root (the GitLab Runner service runs as root by design and starts the jobs as the `--user` account)
        if a.uid == 0 && matches!(a.id, "github" | "azure" | "buildkite" | "teamcity" | "jenkins-agent" | "act_runner" | "woodpecker") || (a.uid == 0 && a.id == "drone" && base(&a.exe) == "drone-runner-exec") {
            hits.push(hit(
                "ci_runner_root",
                Severity::Medium,
                format!("CI agent runs as root: {}", a.name),
                None,
                format!("Program: {}\nThe agent runs as the root user: every job of every connected project can change anything on this server.\nFix: run the agent under its own unprivileged account (the GitHub runner refuses root unless RUNNER_ALLOW_RUNASROOT is set).", a.exe),
            ));
        }
        // credential/registration files
        match a.id {
            "github" => {
                for d in &dirs {
                    for (f, key) in [(".runner", false), (".credentials", false), (".credentials_rsaparams", true)] {
                        files.push((format!("{d}/{f}"), key));
                    }
                    workspaces.push(format!("{d}/_work"));
                }
            }
            "gitlab" => {
                if let Some(c) = arg_val(a, &["--config", "-c"]).filter(|c| c.starts_with('/') && !c.contains("..")) {
                    gitlab_files.push(c);
                }
                if !home.is_empty() && home.starts_with('/') {
                    gitlab_files.push(format!("{}/.gitlab-runner/config.toml", home.trim_end_matches('/')));
                }
            }
            "buildkite" => {
                files.push(("/etc/buildkite-agent/buildkite-agent.cfg".into(), false));
                workspaces.push("/var/lib/buildkite-agent/builds".into());
            }
            "teamcity" => {
                for d in &dirs {
                    files.push((format!("{d}/conf/buildAgent.properties"), false));
                    workspaces.push(format!("{d}/work"));
                }
                files.push(("/opt/buildAgent/conf/buildAgent.properties".into(), false));
                workspaces.push("/opt/buildAgent/work".into());
            }
            "circleci" => {
                if let Some(c) = arg_val(a, &["--config", "-c"]).filter(|c| c.starts_with('/') && !c.contains("..")) {
                    files.push((c, false));
                }
            }
            "jenkins-agent" | "azure" => {
                for d in &dirs {
                    workspaces.push(format!("{d}/_work"));
                    workspaces.push(format!("{d}/workspace"));
                }
            }
            _ => {}
        }
        // shell executor as root (jobs run as the agent's account unless `--user` names another one)
        if a.id == "gitlab" && a.uid == 0 {
            let user_arg = arg_val(a, &["--user", "-u"]);
            if user_arg.as_deref().is_none_or(|u| u == "root" || u == "0") {
                // judged together with config.toml below (needs `executor = "shell"`)
                gitlab_root = true;
            }
        }
    }
    // GitLab config.toml(s) – independent of a running process (a stopped runner keeps its settings)
    gitlab_files.sort();
    gitlab_files.dedup();
    for f in &gitlab_files {
        let Ok(m) = std::fs::symlink_metadata(format!("{prefix}{f}")) else { continue };
        if !m.file_type().is_file() {
            continue;
        }
        files.push((f.clone(), false));
        let Some(text) = tyrosd_core::rootfs::FsRoot::host(prefix).read_string(f, crate::app::SMALL) else { continue };
        let c = gitlab_conf(&text);
        let line = |l: Option<usize>| l.map(|n| format!(" (line {n})")).unwrap_or_default();
        if c.privileged.is_some() {
            hits.push(hit(
                "service_weak_protocol",
                Severity::Low,
                "Weak protocol enabled: GitLab Runner starts privileged containers".into(),
                Some(f.clone()),
                format!("'privileged = true'{} in [runners.docker]: every pipeline job gets full access to the host kernel and devices. This is the documented setup for Docker-in-Docker; it is only safe if the runner serves projects you fully trust.\nFix: use a rootless builder (Kaniko, Buildah) or a separate build machine for untrusted projects.", line(c.privileged)),
            ));
        }
        if c.socket.is_some() {
            hits.push(hit(
                "service_weak_protocol",
                Severity::Low,
                "Weak protocol enabled: GitLab Runner mounts a container socket into jobs".into(),
                Some(f.clone()),
                format!("'volumes'{} contains a container socket (docker.sock/podman.sock): a job controls the whole container engine and thus the host.\nFix: use Docker-in-Docker with a dedicated build host, or a rootless builder.", line(c.socket)),
            ));
        }
        if c.host_net.is_some() || c.strong_cap.is_some() {
            hits.push(hit(
                "service_weak_protocol",
                Severity::Medium,
                "Weak protocol enabled: GitLab Runner containers with host network or strong capabilities".into(),
                Some(f.clone()),
                format!("'network_mode = \"host\"'{} or 'cap_add' with SYS_ADMIN/ALL{}: jobs can reach services on the host's loopback or escape the container.\nFix: remove the option or run such jobs on a separate machine.", line(c.host_net), line(c.strong_cap)),
            ));
        }
        if gitlab_root && c.shell.is_some() {
            hits.push(hit(
                "service_weak_protocol",
                Severity::Medium,
                "Weak protocol enabled: GitLab Runner shell jobs run as root".into(),
                Some(f.clone()),
                format!("The runner process runs as root without '--user' and uses 'executor = \"shell\"'{}: every pipeline job runs commands as root on this server.\nFix: start the service with '--user gitlab-runner' (the default of the package) or use the docker executor.", line(c.shell)),
            ));
        }
    }
    // credential files readable by all users
    files.sort();
    files.dedup();
    let mut checked = 0usize;
    for (f, key) in &files {
        if f.contains("..") || !f.starts_with('/') {
            continue;
        }
        checked += 1;
        if let Some((mode, uid, gid)) = others_read(prefix, f) {
            let (check, sev, title) = if *key {
                ("private_key_readable", Severity::High, "Private key readable by all users")
            } else {
                ("secret_file_readable", Severity::Medium, "CI agent credential readable by all users")
            };
            hits.push(hit(
                check,
                sev,
                title.into(),
                Some(f.clone()),
                format!("Mode {}, owner uid {uid}, group gid {gid}\nReadable for: all users. The file holds the registration or access data of a CI agent: whoever reads it can register a rogue agent or run jobs as this one.\nFix: chmod 600 '{f}' (owner = the agent's account); then register the agent anew if other users could have copied it.", mode_str(mode)),
            ));
        }
    }
    // C6: workspace
    workspaces.sort();
    workspaces.dedup();
    for w in &workspaces {
        if let Some(mode) = open_workspace(prefix, w) {
            hits.push(hit(
                "ci_workspace_writable",
                Severity::Medium,
                "CI build folder writable by all users".into(),
                Some(w.clone()),
                format!("Mode {}: every user of the server can add or replace files in the build folder, and thus change what a pipeline builds.\nFix: chmod 755 '{w}' (owner = the agent's account), or set the sticky bit (chmod +t) if it must stay shared.", mode_str(mode)),
            ));
        }
    }
    hits.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.title.cmp(&b.title)));
    let ci = agents.iter().filter(|a| a.class == "ci").count();
    let ov = agents.len() - ci;
    (hits, vec![("ci_agents", ci), ("overlay_agents", ov), ("ci_files_checked", checked)])
}

/// Entry point of the check run (real system only: the process list does not belong to a mounted foreign root)
pub fn check(ctx: &mut Ctx) {
    let pre = ctx.cfg.sysroot.trim_end_matches('/').to_string();
    let agents = if pre.is_empty() { running("/proc") } else { Vec::new() };
    let passwd = std::fs::read_to_string(format!("{pre}/etc/passwd")).unwrap_or_default();
    let p2 = pre.clone();
    // the file part runs under a time limit (a hanging stat on a network share must not stop the check)
    let Some((hits, stats)) = crate::secrets::run_timed(6, move || analyze(&agents, &p2, &passwd)) else {
        ctx.stat("ci_timeout", 1);
        return;
    };
    for h in hits {
        let cat = match h.check {
            "ci_runner_present" | "overlay_agent_present" | "ci_runner_root" | "ci_workspace_writable" | "service_weak_protocol" => Category::Hardening,
            _ => Category::Exposure,
        };
        let path = h.path.map(|p| format!("{pre}{p}"));
        ctx.add(h.severity, cat, h.check, h.title, path, Some(h.detail));
    }
    for (k, v) in stats {
        ctx.stat(k, v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn put(d: &std::path::Path, rel: &str, mode: u32, body: &str) {
        let p = d.join(rel.trim_start_matches('/'));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    fn dir(d: &std::path::Path, rel: &str, mode: u32) {
        let p = d.join(rel.trim_start_matches('/'));
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    fn agent(id: &'static str, name: &'static str, uid: u32, exe: &str, cwd: &str, cmd: &str) -> Agent {
        Agent { class: "ci", id, name, pid: 5, uid, exe: exe.into(), cwd: cwd.into(), args: cmd.split_whitespace().map(String::from).collect() }
    }
    const PASSWD: &str = "root:x:0:0::/root:/bin/bash\ngitlab-runner:x:998:998::/home/gitlab-runner:/bin/bash\nci:x:1001:1001::/home/ci:/bin/bash\n";

    fn run(root: &std::path::Path, ag: &[Agent]) -> Vec<Hit> {
        dir(root, "/", 0o755);
        analyze(ag, &root.to_string_lossy(), PASSWD).0
    }
    fn checks(h: &[Hit]) -> Vec<(&'static str, Severity)> {
        let mut v: Vec<_> = h.iter().map(|x| (x.check, x.severity)).collect();
        v.sort();
        v
    }

    #[test]
    fn gitlab_config_keys() {
        let t = "concurrent = 4\n[[runners]]\n  name = \"r1\"\n  url = \"https://gitlab.example\"\n  token = \"glrt-SECRETSECRET123\"\n  executor = \"docker\"\n  [runners.docker]\n    image = \"alpine\"\n    privileged = true\n    volumes = [\"/cache\", \"/var/run/docker.sock:/var/run/docker.sock\"]\n    network_mode = \"host\"\n    cap_add = [\"NET_ADMIN\", \"SYS_ADMIN\"]\n";
        let c = gitlab_conf(t);
        assert_eq!((c.privileged, c.socket, c.host_net, c.strong_cap, c.shell), (Some(9), Some(10), Some(11), Some(12), None));
        // multi-line array
        let c = gitlab_conf("[runners.docker]\n  volumes = [\n    \"/cache\",\n    \"/run/podman/podman.sock:/run/podman/podman.sock\"\n  ]\n");
        assert_eq!(c.socket, Some(2));
        // harmless
        assert_eq!(gitlab_conf("concurrent = 1\n[[runners]]\n executor = \"docker\"\n [runners.docker]\n privileged = false\n volumes = [\"/cache\"]\n"), GitlabConf::default());
        let c = gitlab_conf("[[runners]]\n executor = \"shell\"\n");
        assert_eq!(c.shell, Some(2));
        // `privileged = true` in another section does not count; comments do not count
        assert_eq!(gitlab_conf("[[runners]]\n privileged = true\n# [runners.docker]\n").privileged, None);
        assert_eq!(gitlab_conf("[runners.docker]\n# privileged = true\n"), GitlabConf::default());
        let _ = gitlab_conf(&"\u{0}[[[=\n".repeat(5000));
    }

    #[test]
    fn gitlab_findings_and_no_token_in_text() {
        let d = tempfile::tempdir().unwrap();
        put(d.path(), "/etc/gitlab-runner/config.toml", 0o600, "[[runners]]\n token = \"glrt-SECRETSECRET123\"\n executor = \"docker\"\n [runners.docker]\n  privileged = true\n  volumes = [\"/var/run/docker.sock:/var/run/docker.sock\", \"/cache\"]\n");
        let a = agent("gitlab", "GitLab Runner", 0, "/usr/bin/gitlab-runner", "/", "gitlab-runner run --user gitlab-runner --config /etc/gitlab-runner/config.toml");
        let h = run(d.path(), &[a]);
        assert_eq!(checks(&h), vec![("ci_runner_present", Severity::Info), ("service_weak_protocol", Severity::Low), ("service_weak_protocol", Severity::Low)]);
        let all = format!("{h:?}");
        assert!(!all.contains("SECRETSECRET"), "{all}");
        // file readable by others: medium on top
        std::fs::set_permissions(d.path().join("etc/gitlab-runner/config.toml"), std::fs::Permissions::from_mode(0o644)).unwrap();
        let a = agent("gitlab", "GitLab Runner", 0, "/usr/bin/gitlab-runner", "/", "gitlab-runner run --user gitlab-runner");
        let h = run(d.path(), &[a]);
        assert!(h.iter().any(|x| x.check == "secret_file_readable" && x.severity == Severity::Medium && x.path.as_deref() == Some("/etc/gitlab-runner/config.toml")));
        assert!(!format!("{h:?}").contains("SECRETSECRET"));
    }

    #[test]
    fn gitlab_shell_as_root_and_defaults() {
        let d = tempfile::tempdir().unwrap();
        put(d.path(), "/etc/gitlab-runner/config.toml", 0o600, "[[runners]]\n executor = \"shell\"\n");
        // package default: service runs as root, jobs as `--user gitlab-runner`
        let a = agent("gitlab", "GitLab Runner", 0, "/usr/bin/gitlab-runner", "/", "gitlab-runner run --working-directory /home/gitlab-runner --service gitlab-runner --user gitlab-runner");
        assert_eq!(checks(&run(d.path(), &[a])), vec![("ci_runner_present", Severity::Info)]);
        // no --user: shell jobs as root
        let a = agent("gitlab", "GitLab Runner", 0, "/usr/bin/gitlab-runner", "/", "gitlab-runner run");
        let h = run(d.path(), &[a]);
        assert_eq!(checks(&h), vec![("ci_runner_present", Severity::Info), ("service_weak_protocol", Severity::Medium)]);
        // started as the gitlab-runner account: fine
        let a = agent("gitlab", "GitLab Runner", 998, "/usr/bin/gitlab-runner", "/", "gitlab-runner run");
        assert_eq!(checks(&run(d.path(), &[a])), vec![("ci_runner_present", Severity::Info)]);
        // root is not reported for the GitLab Runner as such
        assert!(!run(d.path(), &[agent("gitlab", "GitLab Runner", 0, "/usr/bin/gitlab-runner", "/", "gitlab-runner run --user gitlab-runner")]).iter().any(|h| h.check == "ci_runner_root"));
    }

    #[test]
    fn root_agents_and_workspace() {
        let d = tempfile::tempdir().unwrap();
        dir(d.path(), "/home/ci/actions-runner/_work", 0o777);
        let a = agent("github", "GitHub Actions runner", 0, "/home/ci/actions-runner/bin/Runner.Listener", "/home/ci/actions-runner", "Runner.Listener run");
        let h = run(d.path(), &[a.clone()]);
        assert_eq!(checks(&h), vec![("ci_runner_present", Severity::Info), ("ci_runner_root", Severity::Medium), ("ci_workspace_writable", Severity::Medium)]);
        // sticky bit or normal mode: fine
        dir(d.path(), "/home/ci/actions-runner/_work", 0o1777);
        assert!(!run(d.path(), &[a.clone()]).iter().any(|h| h.check == "ci_workspace_writable"));
        dir(d.path(), "/home/ci/actions-runner/_work", 0o755);
        let mut ok = a.clone();
        ok.uid = 1001;
        assert_eq!(checks(&run(d.path(), &[ok])), vec![("ci_runner_present", Severity::Info)]);
        // the Jenkins agent and Buildkite as root
        let j = agent("jenkins-agent", "Jenkins agent", 0, "/usr/bin/java", "/home/jenkins", "java -jar remoting.jar -url x -workDir /home/jenkins");
        assert!(run(d.path(), &[j]).iter().any(|h| h.check == "ci_runner_root"));
    }

    #[test]
    fn github_credential_files() {
        let d = tempfile::tempdir().unwrap();
        for (f, m) in [(".runner", 0o644), (".credentials", 0o600), (".credentials_rsaparams", 0o644)] {
            put(d.path(), &format!("/home/ci/actions-runner/{f}"), m, "CANARY-SECRET");
        }
        let a = agent("github", "GitHub Actions runner", 1001, "/home/ci/actions-runner/bin/Runner.Listener", "/home/ci/actions-runner", "Runner.Listener run");
        let h = run(d.path(), &[a]);
        let c = checks(&h);
        assert!(c.contains(&("secret_file_readable", Severity::Medium)) && c.contains(&("private_key_readable", Severity::High)), "{c:?}");
        assert_eq!(h.iter().filter(|x| x.check == "secret_file_readable" || x.check == "private_key_readable").count(), 2);
        assert!(!format!("{h:?}").contains("CANARY"));
        // a parent folder without o+x protects the files
        dir(d.path(), "/home/ci", 0o700);
        assert!(!run(d.path(), &[agent("github", "GitHub Actions runner", 1001, "/home/ci/actions-runner/bin/Runner.Listener", "/home/ci/actions-runner", "Runner.Listener run")]).iter().any(|h| h.check == "secret_file_readable"));
    }

    #[test]
    fn overlay_presence_and_nothing_without_agents() {
        let d = tempfile::tempdir().unwrap();
        let o = Agent { class: "overlay", id: "tailscale", name: "Tailscale", pid: 4, uid: 0, exe: "/usr/sbin/tailscaled".into(), cwd: "/".into(), args: vec!["tailscaled".into()] };
        let h = run(d.path(), &[o]);
        assert_eq!(checks(&h), vec![("overlay_agent_present", Severity::Info)]);
        assert!(run(d.path(), &[]).is_empty(), "null line: nothing without agents and without files");
    }

    #[test]
    fn symlinks_fifo_and_odd_paths_are_skipped() {
        let d = tempfile::tempdir().unwrap();
        put(d.path(), "/tmp/real", 0o666, "x");
        std::fs::create_dir_all(d.path().join("etc/gitlab-runner")).unwrap();
        std::os::unix::fs::symlink(d.path().join("tmp/real"), d.path().join("etc/gitlab-runner/config.toml")).unwrap();
        assert!(run(d.path(), &[]).is_empty());
        std::fs::remove_file(d.path().join("etc/gitlab-runner/config.toml")).unwrap();
        let f = std::ffi::CString::new(d.path().join("etc/gitlab-runner/config.toml").to_string_lossy().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(f.as_ptr(), 0o666) }, 0);
        assert!(run(d.path(), &[]).is_empty(), "FIFO is not opened");
        // a path argument with `..` is ignored
        let a = agent("gitlab", "GitLab Runner", 998, "/usr/bin/gitlab-runner", "/", "gitlab-runner run --config /etc/../etc/passwd");
        assert!(!run(d.path(), &[a]).iter().any(|h| h.path.as_deref().is_some_and(|p| p.contains(".."))));
    }

    #[test]
    fn process_list_from_a_fake_proc() {
        let d = tempfile::tempdir().unwrap();
        let mk = |pid: &str, comm: &str, exe: &str, cmd: &str| {
            let p = d.path().join(pid);
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join("comm"), format!("{comm}\n")).unwrap();
            std::fs::write(p.join("cmdline"), cmd.replace(' ', "\0")).unwrap();
            let _ = std::os::unix::fs::symlink(exe, p.join("exe"));
            let _ = std::os::unix::fs::symlink("/home/ci", p.join("cwd"));
        };
        mk("100", "gitlab-runner", "/usr/bin/gitlab-runner", "gitlab-runner run --user x");
        mk("101", "gitlab-runner", "/usr/bin/gitlab-runner", "gitlab-runner status");
        mk("102", "tailscaled", "/usr/sbin/tailscaled", "tailscaled --state=/x");
        mk("103", "bash", "/usr/bin/bash", "bash -c gitlab-runner run");
        mk("104", "java", "/usr/bin/java", "java -jar /usr/share/java/jenkins.war");
        mk("105", "java", "/usr/bin/java", "java -jar remoting.jar -url https://ci -secret abc123");
        mk("106", "Runner.Listener", "/home/ci/actions-runner/bin/Runner.Listener", "Runner.Listener run");
        mk("107", "Runner.Worker", "/home/ci/actions-runner/bin/Runner.Worker", "Runner.Worker spawnclient 1 2");
        mk("108", "buildkite-agent", "/usr/bin/buildkite-agent", "buildkite-agent annotate x");
        std::fs::create_dir_all(d.path().join("self")).unwrap();
        std::fs::write(d.path().join("cpuinfo"), "x").unwrap();
        let a = running(&d.path().to_string_lossy());
        let ids: Vec<(&str, &str)> = a.iter().map(|x| (x.class, x.id)).collect();
        assert_eq!(ids, vec![("ci", "github"), ("ci", "gitlab"), ("ci", "jenkins-agent"), ("overlay", "tailscale")], "{a:?}");
        // the secret in the command line is part of `args` (needed to find `--config`) but never of a text
        let j = a.iter().find(|x| x.id == "jenkins-agent").unwrap();
        let h = analyze(std::slice::from_ref(j), &d.path().to_string_lossy(), PASSWD).0;
        assert!(!format!("{h:?}").contains("abc123"));
        assert!(running("/nonexistent-proc").is_empty());
    }
}
