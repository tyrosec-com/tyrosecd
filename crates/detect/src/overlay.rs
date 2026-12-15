//! Plan B6 / T3: overlay VPN agents (Tailscale, ZeroTier, NetBird, Nebula, Headscale). Legitimate for many customers, but they
//! open a path past the firewall: reported **once** as information (rule `overlay_agent`), higher only with other signs (program
//! in a temporary folder, web server in the process chain; correlation with earlier attack alerts happens in the ingest).
//!
//! No dependency on the rest of the crate: the check crate includes this very source (`#[path]`) for the "agent is running"
//! inventory, so both sides always use the same list. The tunnel tools of attackers stay in `TUNNEL` (`lib.rs`), unchanged.

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Overlay {
    /// short id used in the "known" key (`overlay|<id>|<exe>`)
    pub id: &'static str,
    /// product name for the title
    pub name: &'static str,
}

fn base(s: &str) -> &str {
    s.trim_end_matches(" (deleted)").rsplit('/').next().unwrap_or(s)
}

/// The overlay agent a (new) process is, `None` otherwise. Short-lived CLI calls (`tailscale up`, `zerotier-cli join`,
/// `netbird up`, `headscale nodes list`) are no daemons and stay silent.
pub fn kind_of(comm: &str, exe_path: &str, cmdline: &str) -> Option<Overlay> {
    let exe = base(exe_path);
    let w: Vec<&str> = cmdline.split_whitespace().collect();
    let argv0 = w.first().map(|a| base(a)).unwrap_or("");
    let is = |n: &str| exe == n || comm == n || argv0 == n;
    let has = |x: &str| w.iter().skip(1).any(|a| *a == x);
    if is("tailscaled") {
        return Some(Overlay { id: "tailscale", name: "Tailscale" });
    }
    if is("zerotier-one") {
        return Some(Overlay { id: "zerotier", name: "ZeroTier" });
    }
    // NetBird: the daemon is `netbird service run` (the CLI `netbird up/status` talks to it)
    if is("netbird") && has("service") && has("run") {
        return Some(Overlay { id: "netbird", name: "NetBird" });
    }
    // Nebula: `nebula -config …` (not `nebula-cert`)
    if is("nebula") && (has("-config") || has("--config")) {
        return Some(Overlay { id: "nebula", name: "Nebula" });
    }
    // Headscale (self-hosted Tailscale control server)
    if is("headscale") && has("serve") {
        return Some(Overlay { id: "headscale", name: "Headscale" });
    }
    None
}

/// Program installed outside the package folders (`/usr/local/bin`, `/opt`, a home folder …): the inventory notes it
pub fn outside_packages(exe_path: &str) -> bool {
    let p = exe_path.trim_end_matches(" (deleted)");
    !["/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/", "/usr/lib/", "/usr/libexec/", "/var/lib/zerotier-one/"].iter().any(|d| p.starts_with(d))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(comm: &str, exe: &str, cmd: &str) -> Option<&'static str> {
        kind_of(comm, exe, cmd).map(|o| o.id)
    }

    #[test]
    fn daemons_are_recognised() {
        assert_eq!(id("tailscaled", "/usr/sbin/tailscaled", "/usr/sbin/tailscaled --state=/var/lib/tailscale/tailscaled.state --socket=/run/tailscale/tailscaled.sock --port=41641"), Some("tailscale"));
        assert_eq!(id("tailscaled", "/usr/local/bin/tailscaled", "tailscaled --tun=userspace-networking"), Some("tailscale"));
        assert_eq!(id("zerotier-one", "/usr/sbin/zerotier-one", "zerotier-one -d"), Some("zerotier"));
        assert_eq!(id("netbird", "/usr/bin/netbird", "/usr/bin/netbird service run --log-level info"), Some("netbird"));
        assert_eq!(id("nebula", "/usr/local/bin/nebula", "/usr/local/bin/nebula -config /etc/nebula/config.yml"), Some("nebula"));
        assert_eq!(id("headscale", "/usr/bin/headscale", "/usr/bin/headscale serve"), Some("headscale"));
        assert_eq!(kind_of("tailscaled", "/usr/sbin/tailscaled", "").unwrap().name, "Tailscale");
    }

    #[test]
    fn cli_calls_and_look_alikes_are_silent() {
        for (comm, exe, cmd) in [
            ("tailscale", "/usr/bin/tailscale", "tailscale status"),
            ("tailscale", "/usr/bin/tailscale", "tailscale up --ssh --advertise-exit-node"),
            ("zerotier-cli", "/usr/sbin/zerotier-cli", "zerotier-cli listnetworks"),
            ("zerotier-cli", "/usr/sbin/zerotier-cli", "zerotier-cli join 8056c2e21c000001"),
            ("netbird", "/usr/bin/netbird", "netbird up"),
            ("netbird", "/usr/bin/netbird", "netbird status"),
            ("nebula-cert", "/usr/local/bin/nebula-cert", "nebula-cert sign -name x"),
            ("nebula", "/usr/local/bin/nebula", "nebula -version"),
            ("headscale", "/usr/bin/headscale", "headscale nodes list"),
            ("vim", "/usr/bin/vim", "vim /etc/default/tailscaled"),
            ("less", "/usr/bin/less", "less /var/log/zerotier-one.log"),
            ("grep", "/usr/bin/grep", "grep tailscaled /var/log/syslog"),
            ("apt", "/usr/bin/apt", "apt install tailscale"),
            ("systemctl", "/usr/bin/systemctl", "systemctl restart tailscaled"),
        ] {
            assert_eq!(id(comm, exe, cmd), None, "{cmd}");
        }
        assert_eq!(id("", "", ""), None);
    }

    #[test]
    fn package_folders() {
        assert!(!outside_packages("/usr/sbin/tailscaled"));
        assert!(!outside_packages("/usr/bin/zerotier-one"));
        assert!(outside_packages("/usr/local/bin/tailscaled"));
        assert!(outside_packages("/opt/tailscale/tailscaled"));
        assert!(outside_packages("/home/u/bin/tailscaled"));
    }
}
