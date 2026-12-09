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
