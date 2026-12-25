//! Process information from /proc (read only), with the process memory as fallback for processes that have
//! already exited (`tyrosd_core::proctable`, fed by the proc connector).

pub struct Info {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub exe: String,
    pub cmdline: String,
    /// already exited – values from the process memory
    pub gone: bool,
}

pub fn info(pid: u32) -> Option<Info> {
    live(pid).or_else(|| {
        let e = tyrosd_core::proctable::recall(pid as i32)?;
        Some(Info { pid, ppid: e.ppid.max(0) as u32, comm: e.comm, exe: e.exe, cmdline: e.cmdline, gone: true })
    })
}

fn live(pid: u32) -> Option<Info> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (l, r) = (stat.find('(')?, stat.rfind(')')?);
    let comm = stat[l + 1..r].to_string();
    let ppid = stat[r + 2..].split_whitespace().nth(1)?.parse().ok()?;
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|b| b.split(|c| *c == 0).filter(|s| !s.is_empty()).map(|s| String::from_utf8_lossy(s).into_owned()).collect::<Vec<_>>().join(" "))
        .unwrap_or_default();
    Some(Info { pid, ppid, comm, exe, cmdline: cmdline.chars().take(2000).collect(), gone: false })
}

/// One link of the process chain with program and command line (from /proc or the process memory)
#[derive(Clone, Debug, Default)]
pub struct Link {
    pub comm: String,
    pub exe: String,
    pub cmdline: String,
}

/// [process, parent, grandparent, …] with program and command line – exited links from the process memory, where the
/// command line is the one read right at the start (a running program may rewrite its own later)
pub fn links(pid: u32, depth: usize) -> Vec<Link> {
    let mut out = Vec::new();
    let mut cur = pid;
    while out.len() < depth {
        let (link, ppid) = match live(cur) {
            Some(i) => {
                // command line of the start if known (process memory, same program), else the current one
                let cmd = tyrosd_core::proctable::get(cur as i32, None)
                    .filter(|e| e.exe == i.exe && !e.cmdline.is_empty())
                    .map(|e| e.cmdline)
                    .unwrap_or(i.cmdline);
                (Link { comm: i.comm, exe: i.exe, cmdline: cmd }, i.ppid as i32)
            }
            None => match tyrosd_core::proctable::get(cur as i32, None) {
                Some(e) if !e.comm.is_empty() => (Link { comm: e.comm, exe: e.exe, cmdline: e.cmdline }, e.ppid),
                _ => break,
            },
        };
        out.push(link);
        if ppid <= 1 || ppid as u32 == cur {
            break;
        }
        cur = ppid as u32;
    }
    out
}

/// 0.9.15 (RB-1): the chain names for **exceptions** – each parent keeps its name only if its program (or script) is a
/// system program of that name (`trust::trusted_name`); others become `?<name>` and match no list. The process itself
/// (`[0]`) keeps its name. Never use this chain to *raise* suspicion (web server in the chain) – only to grant
/// exceptions (monitoring agents, cron, firewall managers).
pub fn trusted_chain(pid: u32, depth: usize) -> Vec<String> {
    trusted_names(&links(pid, depth), &tyrosd_core::trust::system_program_file)
}

pub fn trusted_names(links: &[Link], file_ok: &dyn Fn(&str) -> bool) -> Vec<String> {
    links
        .iter()
        .enumerate()
        .map(|(i, l)| {
            if i == 0 {
                return l.comm.clone();
            }
            tyrosd_core::trust::trusted_name(&l.comm, &l.exe, &l.cmdline, file_ok).unwrap_or_else(|| format!("?{}", l.comm))
        })
        .collect()
}

/// Names of the process chain: [process, parent, grandparent, …] – exited links from the process memory
pub fn chain(pid: u32, depth: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = pid;
    while out.len() < depth {
        let Some(i) = live(cur) else {
            out.extend(tyrosd_core::proctable::chain(cur as i32, depth - out.len()));
            break;
        };
        out.push(i.comm);
        if i.ppid <= 1 {
            break;
        }
        cur = i.ppid;
    }
    out
}

/// 0.9.19: names (comm) of container runtime programs whose command line carries the container id
fn container_runtime(comm: &str) -> bool {
    comm.starts_with("containerd-shim") || matches!(comm, "runc" | "crun" | "conmon")
}

/// The program file of a runtime link must lie in a place only root writes to and carry the name the process shows: a copy of
/// `/bin/sh` named `runc` in /tmp (or a deleted or unreadable file) does not make the id on its command line count. Hint, not proof.
fn runtime_exe_ok(comm: &str, exe: &str) -> bool {
    const OK: &[&str] = &["/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/", "/usr/libexec/", "/usr/lib/", "/bin/", "/sbin/", "/opt/", "/snap/"];
    if exe.is_empty() || exe.contains("..") || exe.contains(" (deleted)") || !exe.starts_with('/') {
        return false;
    }
    let k3s = exe.starts_with("/var/lib/rancher/") && exe.contains("/bin/");
    if !(OK.iter().any(|p| exe.starts_with(p)) || k3s) {
        return false;
    }
    // comm is the program name cut to 15 characters
    let base = exe.rsplit('/').next().unwrap_or("");
    !base.is_empty() && (base.starts_with(comm) || comm.starts_with(base))
}

/// The chain of a detection names a container runtime (cheap check on the names that are already there)
pub fn chain_has_container_runtime(chain: &[String]) -> bool {
    chain.iter().any(|c| container_runtime(c))
}

/// 0.9.19: `Container: docker:<12 hex>` line for the detail text, from the command line of a container runtime link
/// (`containerd-shim-runc-v2 -namespace moby -id <64 hex> ...`, conmon `--cid <64 hex>`). Strict: the id must be exactly 64 lower-case
/// hex digits and the namespace a short `[a-z0-9._-]` word - nothing else of the (attacker-influenced) command line is taken over;
/// only 12 id characters are shown. The container's name is not known to the agent and is never made up. `None` when no runtime
/// link or no valid id is there (container already gone).
pub fn container_line(links: &[Link]) -> Option<String> {
    links.iter().filter(|l| container_runtime(&l.comm) && runtime_exe_ok(&l.comm, &l.exe)).find_map(|l| {
        let (mut id, mut ns): (Option<&str>, Option<&str>) = (None, None);
        let mut it = l.cmdline.split_whitespace().take(64);
        while let Some(a) = it.next() {
            match a {
                "-id" | "--cid" if id.is_none() => id = it.next(),
                "-namespace" | "--namespace" if ns.is_none() => ns = it.next(),
                _ => {}
            }
        }
        let id = id.filter(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))?;
        let kind = if l.comm == "conmon" {
            // conmon is started by Podman and by CRI-O alike: name the kind only when the arguments say so, never guess
            if l.cmdline.contains("podman") {
                "podman".to_string()
            } else if l.cmdline.contains("crio") || l.cmdline.contains("cri-o") {
                "crio".to_string()
            } else {
                "container".to_string()
            }
        } else {
            match ns.filter(|n| !n.is_empty() && n.len() <= 32 && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))) {
                None | Some("moby") => "docker".to_string(),
                Some("k8s.io") => "k8s".to_string(),
                Some(n) => format!("containerd-{n}"),
            }
        };
        Some(format!("Container: {kind}:{}", &id[..12]))
    })
}

#[cfg(test)]
mod container_tests {
    use super::*;

    const ID: &str = "3f2a9c1b7d4e5a60918273645fedcba03f2a9c1b7d4e5a60918273645fedcba0";

    fn link(comm: &str, cmd: &str) -> Link {
        Link { comm: comm.into(), exe: format!("/usr/bin/{comm}"), cmdline: cmd.into() }
    }

    fn shim(cmd: &str) -> Vec<Link> {
        vec![link("sh", "sh -c id"), link("containerd-shim", cmd), link("systemd", "/sbin/init")]
    }

    #[test]
    fn line_from_a_real_shim_chain() {
        let id = &ID[..64];
        let l = container_line(&shim(&format!("/usr/bin/containerd-shim-runc-v2 -namespace moby -id {id} -address /run/containerd/containerd.sock")));
        assert_eq!(l.as_deref(), Some(&*format!("Container: docker:{}", &id[..12])));
        // k8s namespace, other namespace, podman conmon
        let k = container_line(&shim(&format!("containerd-shim-runc-v2 -namespace k8s.io -id {id} -address x")));
        assert_eq!(k.as_deref(), Some(&*format!("Container: k8s:{}", &id[..12])));
        let o = container_line(&shim(&format!("containerd-shim-runc-v2 -namespace buildkit -id {id}")));
        assert_eq!(o.as_deref(), Some(&*format!("Container: containerd-buildkit:{}", &id[..12])));
        // conmon: Podman and CRI-O both start it - the kind only when the arguments say so, otherwise neutral
        let cr = container_line(&[link("conmon", &format!("conmon --api-version 1 --cid {id} --exit-command /usr/bin/crio"))]);
        assert_eq!(cr.as_deref(), Some(&*format!("Container: crio:{}", &id[..12])));
        let nn = container_line(&[link("conmon", &format!("conmon --cid {id} -u {id}"))]);
        assert_eq!(nn.as_deref(), Some(&*format!("Container: container:{}", &id[..12])));
        let c = container_line(&[link("conmon", &format!("conmon --api-version 1 --cid {id} --exit-command /usr/bin/podman"))]);
        assert_eq!(c.as_deref(), Some(&*format!("Container: podman:{}", &id[..12])));
        // format the control center reads: one line, `Container: <kind>:<12 hex>`
        for s in [l, k, o, c].into_iter().flatten() {
            assert!(!s.contains('\n') && s.len() <= 64);
            let rest = s.strip_prefix("Container: ").unwrap();
            let (kind, hex) = rest.rsplit_once(':').unwrap();
            assert!(!kind.is_empty() && hex.len() == 12 && hex.bytes().all(|b| b.is_ascii_hexdigit()), "{s}");
        }
    }

    /// the runtime link must be a real system program: a forged `runc` from /tmp (or deleted, or unreadable) is no source
    #[test]
    fn runtime_program_must_come_from_a_system_path() {
        let id = &ID[..64];
        let with_exe = |comm: &str, exe: &str| {
            vec![Link { comm: comm.into(), exe: exe.into(), cmdline: format!("{comm} -namespace moby -id {id}") }]
        };
        for ok in [("containerd-shim", "/usr/bin/containerd-shim-runc-v2"), ("runc", "/usr/sbin/runc"), ("runc", "/usr/local/bin/runc"), ("crun", "/usr/libexec/crun"),
            ("containerd-shim", "/var/lib/rancher/k3s/data/abc123/bin/containerd-shim-runc-v2"), ("runc", "/snap/docker/2915/bin/runc"), ("runc", "/opt/x/bin/runc")] {
            assert!(container_line(&with_exe(ok.0, ok.1)).is_some(), "{ok:?}");
        }
        for bad in [("runc", "/tmp/runc"), ("runc", "/dev/shm/runc"), ("runc", "/var/tmp/runc"), ("runc", "/home/eve/runc"), ("runc", "/root/runc"),
            ("runc", "/usr/bin/runc (deleted)"), ("runc", ""), ("runc", "/usr/bin/../../tmp/runc"), ("runc", "runc"),
            ("runc", "/usr/bin/bash"), ("runc", "/var/lib/other/bin/runc"), ("runc", "/var/lib/rancher/")] {
            assert!(container_line(&with_exe(bad.0, bad.1)).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn bad_ids_give_no_line() {
        let id = &ID[..64];
        let none = |cmd: String| container_line(&shim(&cmd)).is_none();
        assert!(none(format!("containerd-shim-runc-v2 -namespace moby -id {}", &id[..63])), "too short");
        assert!(none(format!("containerd-shim-runc-v2 -namespace moby -id {id}0")), "too long");
        assert!(none(format!("containerd-shim-runc-v2 -namespace moby -id {}", id.to_uppercase())), "upper case");
        assert!(none(format!("containerd-shim-runc-v2 -namespace moby -id {}g", &id[..63])), "not hex");
        assert!(none("containerd-shim-runc-v2 -namespace moby -id ; rm -rf /".to_string()));
        assert!(none("containerd-shim-runc-v2 -namespace moby".to_string()), "no id");
        // no runtime link in the chain (container gone), or a link that only looks like one in its command line
        assert!(container_line(&[link("sh", &format!("sh -id {id}")), link("bash", &format!("-id {id}"))]).is_none());
        assert!(container_line(&[]).is_none());
        // a hostile namespace is not taken over (control characters, long, upper case): falls back to the plain form
        for ns in ["a\u{7}b", &"x".repeat(40), "Moby;x"] {
            let l = container_line(&shim(&format!("containerd-shim -namespace {ns} -id {id}"))).unwrap();
            assert_eq!(l, format!("Container: docker:{}", &id[..12]), "{ns:?}");
        }
    }

    #[test]
    fn only_runtime_names_trigger_the_lookup() {
        let ch = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(chain_has_container_runtime(&ch(&["id", "sh", "containerd-shim", "systemd"])));
        assert!(chain_has_container_runtime(&ch(&["id", "runc", "containerd-shim-runc-v2"])));
        assert!(chain_has_container_runtime(&ch(&["x", "conmon"])) && chain_has_container_runtime(&ch(&["x", "crun"])));
        assert!(!chain_has_container_runtime(&ch(&["id", "bash", "sshd", "containerd"])), "plain containerd is not a runtime link");
        assert!(!chain_has_container_runtime(&[]));
    }
}
