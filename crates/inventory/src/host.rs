//! Hardening-relevant system information for the security score (plan B2):
//! effective SSH server settings and "reboot required".
//! Only reads files – no `sshd -T`, no process start.

use std::path::Path;

use serde::Serialize;

#[derive(Serialize, Debug, Default, Clone, PartialEq)]
pub struct Ssh {
    /// sshd installed (configuration found)
    pub present: bool,
    /// yes | no | prohibit-password | forced-commands-only (default: prohibit-password)
    pub permit_root_login: String,
    pub password_authentication: bool,
    pub kbd_interactive_authentication: bool,
    pub permit_empty_passwords: bool,
    pub ports: Vec<u16>,
}

/// Read the sshd configuration: first value wins (like sshd), `Include` is expanded in place,
/// `Match` blocks are ignored for the global values.
pub fn ssh(root: &str) -> Ssh {
    let main = format!("{}/etc/ssh/sshd_config", root.trim_end_matches('/'));
    if !Path::new(&main).exists() {
        return Ssh::default();
    }
    let mut vals: Vec<(String, String)> = Vec::new();
    read_conf(root, &main, &mut vals, 0);
    let get = |k: &str| vals.iter().find(|(key, _)| key == k).map(|(_, v)| v.to_lowercase());
    let yes = |k: &str, default: bool| get(k).map(|v| v == "yes").unwrap_or(default);
    let mut ports: Vec<u16> = vals.iter().filter(|(k, _)| k == "port").filter_map(|(_, v)| v.parse().ok()).collect();
    if ports.is_empty() {
        ports.push(22);
    }
    ports.dedup();
    // ChallengeResponseAuthentication is the old name of KbdInteractiveAuthentication
    let kbd = get("kbdinteractiveauthentication").or_else(|| get("challengeresponseauthentication"));
    Ssh {
        present: true,
        permit_root_login: get("permitrootlogin").unwrap_or_else(|| "prohibit-password".into()),
        password_authentication: yes("passwordauthentication", true),
        kbd_interactive_authentication: kbd.map(|v| v == "yes").unwrap_or(true),
        permit_empty_passwords: yes("permitemptypasswords", false),
        ports,
    }
}

fn read_conf(root: &str, path: &str, out: &mut Vec<(String, String)>, depth: u8) {
    if depth > 4 {
        return;
    }
    let Ok(s) = std::fs::read_to_string(path) else { return };
    for line in s.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let mut it = l.splitn(2, |c: char| c.is_whitespace() || c == '=');
        let key = it.next().unwrap_or("").to_lowercase();
        let val = it.next().unwrap_or("").trim().trim_start_matches('=').trim().trim_matches('"').to_string();
        if key == "match" {
            return; // from here on only conditional values
        }
        if key == "include" {
            for pat in val.split_whitespace() {
                let full = if pat.starts_with('/') { format!("{}{}", root.trim_end_matches('/'), pat) } else { format!("{}/etc/ssh/{}", root.trim_end_matches('/'), pat) };
                let mut files = expand(&full);
                files.sort();
                for f in files {
                    read_conf(root, &f, out, depth + 1);
                }
            }
            continue;
        }
        if key == "port" || !out.iter().any(|(k, _)| *k == key) {
            out.push((key, val));
        }
    }
}

/// simple glob expansion for `Include /etc/ssh/sshd_config.d/*.conf`
fn expand(pat: &str) -> Vec<String> {
    let Some(star) = pat.rfind('*') else { return vec![pat.to_string()] };
    let dir_end = pat[..star].rfind('/').unwrap_or(0);
    let (dir, file_pat) = (&pat[..dir_end], &pat[dir_end + 1..]);
    let (pre, suf) = file_pat.split_once('*').unwrap_or((file_pat, ""));
    let Ok(rd) = std::fs::read_dir(dir) else { return vec![] };
    rd.flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(pre) && n.ends_with(suf))
        .map(|n| format!("{dir}/{n}"))
        .collect()
}

#[derive(Serialize, Debug, Default)]
pub struct Reboot {
    pub running_kernel: String,
    pub newest_kernel: String,
    /// /var/run/reboot-required (Debian/Ubuntu) present
    pub flag_file: bool,
    pub required: bool,
}

pub fn reboot() -> Reboot {
    let running = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string();
    let newest = std::fs::read_dir("/boot")
        .map(|rd| {
            let mut ks: Vec<String> = rd
                .flatten()
                .filter_map(|e| e.file_name().to_string_lossy().strip_prefix("vmlinuz-").map(str::to_string))
                .filter(|v| !v.contains("rescue"))
                .collect();
            ks.sort_by(|a, b| version_key(a).cmp(&version_key(b)));
            ks.pop().unwrap_or_default()
        })
        .unwrap_or_default();
    let flag = Path::new("/var/run/reboot-required").exists() || Path::new("/run/reboot-required").exists();
    let required = flag || (!newest.is_empty() && !running.is_empty() && newest != running);
    Reboot { running_kernel: running, newest_kernel: newest, flag_file: flag, required }
}

/// USB mass storage drivers (usb-storage, uas): available, loaded, blocked? (0.9.7, usb2shell CVE-2026-98232 – the
/// central server suggests blocking them until the kernel is updated, only where a matching kernel flaw is open)
#[derive(Serialize, Debug, Default, PartialEq)]
pub struct UsbStorage {
    /// "module" (loadable), "builtin" (compiled into the kernel, cannot be blocked via modprobe), "none"
    pub driver: String,
    pub loaded: bool,
    /// `install usb-storage /bin/false` (or /bin/true) in modprobe.d – loading is prevented
    pub blocked: bool,
    /// only `blacklist usb-storage` – does not stop loading on demand
    pub blacklisted: bool,
}

pub fn usb_storage(root: &str) -> UsbStorage {
    let rel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string();
    // live system: the module directory is inaccessible inside the service (ProtectKernelModules) – read through
    // PID 1's root (0.9.15; before, `driver` was "none" on every server); test roots: under the prefix
    let rd = |name: &str| {
        if root.is_empty() || root == "/" {
            tyrosd_core::kmod::read_for(&rel, name).unwrap_or_default()
        } else {
            std::fs::read_to_string(format!("{root}/lib/modules/{rel}/{name}")).unwrap_or_default()
        }
    };
    let builtin = rd("modules.builtin").lines().any(|l| l.ends_with("/usb-storage.ko") || l.ends_with("/uas.ko"));
    let module = rd("modules.dep").lines().any(|l| l.contains("/usb-storage.ko") || l.contains("/uas.ko"));
    let loaded = Path::new(&format!("{root}/sys/module/usb_storage")).exists() || Path::new(&format!("{root}/sys/module/uas")).exists();
    // module directory not readable at all: a loaded loadable driver (`initstate` exists only for modules, not for
    // built-in drivers) still shows that USB storage works
    let module = module
        || (!builtin && ["usb_storage", "uas"].iter().any(|m| Path::new(&format!("{root}/sys/module/{m}/initstate")).exists()));
    let (mut blocked, mut blacklisted) = (false, false);
    for dir in ["/etc/modprobe.d", "/usr/lib/modprobe.d", "/lib/modprobe.d", "/run/modprobe.d"] {
        let Ok(rdir) = std::fs::read_dir(format!("{root}{dir}")) else { continue };
        for e in rdir.flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".conf")) {
            let (b, bl) = modprobe_blocks(&std::fs::read_to_string(e.path()).unwrap_or_default());
            blocked |= b;
            blacklisted |= bl;
        }
    }
    let driver = if builtin { "builtin" } else if module { "module" } else { "none" };
    UsbStorage { driver: driver.into(), loaded, blocked, blacklisted }
}

/// modprobe.d content → (usb-storage blocked via `install … /bin/false|true`, only blacklisted)
pub fn modprobe_blocks(conf: &str) -> (bool, bool) {
    let mut blocked = false;
    let mut blacklisted = false;
    for l in conf.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
        let w: Vec<&str> = l.split_whitespace().collect();
        let is_usb = |m: &str| m == "usb-storage" || m == "usb_storage";
        match w.as_slice() {
            ["install", m, cmd, ..] if is_usb(m) && (cmd.ends_with("/false") || cmd.ends_with("/true")) => blocked = true,
            ["blacklist", m] if is_usb(m) => blacklisted = true,
            _ => {}
        }
    }
    (blocked, blacklisted)
}

/// Compare kernel versions numerically: "6.8.0-49-generic" → [6, 8, 0, 49]
pub fn version_key(v: &str) -> Vec<u64> {
    v.split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty()).filter_map(|s| s.parse().ok()).collect()
}

#[cfg(test)]
mod tests {

    #[test]
    fn usb_storage_blocking() {
        assert_eq!(modprobe_blocks("install usb-storage /bin/false
install uas /bin/false
"), (true, false));
        assert_eq!(modprobe_blocks("install usb_storage /bin/true"), (true, false));
        assert_eq!(modprobe_blocks("blacklist usb-storage
"), (false, true));
        assert_eq!(modprobe_blocks("# install usb-storage /bin/false
blacklist pcspkr"), (false, false));
        assert_eq!(modprobe_blocks("install usb-storage /sbin/modprobe --ignore-install usb-storage"), (false, false), "not a block");
    }

    use super::*;

    #[test]
    fn sshd_first_value_wins_and_includes() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().to_str().unwrap();
        std::fs::create_dir_all(format!("{r}/etc/ssh/sshd_config.d")).unwrap();
        std::fs::write(format!("{r}/etc/ssh/sshd_config.d/50-cloud.conf"), "PasswordAuthentication yes\nPermitRootLogin yes\n").unwrap();
        std::fs::write(
            format!("{r}/etc/ssh/sshd_config"),
            "Include /etc/ssh/sshd_config.d/*.conf\nPort 2222\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nMatch User backup\n  PasswordAuthentication yes\n",
        )
        .unwrap();
        let s = ssh(r);
        assert!(s.present);
        assert!(s.password_authentication); // Include is at the top → wins (as in Ubuntu cloud images)
        assert_eq!(s.permit_root_login, "yes");
        assert!(!s.kbd_interactive_authentication);
        assert_eq!(s.ports, vec![2222]);
    }

    #[test]
    fn sshd_defaults() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().to_str().unwrap();
        std::fs::create_dir_all(format!("{r}/etc/ssh")).unwrap();
        std::fs::write(format!("{r}/etc/ssh/sshd_config"), "# empty\n").unwrap();
        let s = ssh(r);
        assert_eq!(s.permit_root_login, "prohibit-password");
        assert!(s.password_authentication);
        assert_eq!(s.ports, vec![22]);
        assert!(!ssh("/does/not/exist").present);
    }

    #[test]
    fn kernel_order() {
        let mut v = vec!["6.8.0-49-generic", "6.8.0-100-generic", "6.8.0-9-generic"];
        v.sort_by(|a, b| version_key(a).cmp(&version_key(b)));
        assert_eq!(v.last().unwrap(), &"6.8.0-100-generic");
    }
}
