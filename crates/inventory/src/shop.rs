//! Stage C: shop detection in the webroots and outgoing connections (egress inventory).

use std::collections::BTreeMap;

use serde::Serialize;

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Shop {
    /// Magento | Shopware | WooCommerce | PrestaShop | JTL-Shop
    pub kind: String,
    pub root: String,
    pub version: String,
}

/// Shop kinds among the detected apps
const SHOP_KINDS: &[&str] = &["Magento", "Shopware", "Shopware 5", "WooCommerce", "PrestaShop", "JTL-Shop"];

/// Shops among the detected apps (same detection as `apps` in the inventory)
pub fn from_apps(apps: &[crate::app::App]) -> Vec<Shop> {
    apps.iter().filter(|a| SHOP_KINDS.contains(&a.kind.as_str())).map(|a| Shop { kind: a.kind.clone(), root: a.root.clone(), version: a.version.clone() }).collect()
}

pub fn shops(webroots: &[String]) -> Vec<Shop> {
    from_apps(&crate::app::detect(webroots))
}

#[derive(Serialize, Debug, Clone)]
pub struct Egress {
    pub process: String,
    pub exe: String,
    pub remote: String,
    pub port: u16,
    pub count: u32,
    /// the process is a web server / PHP process or runs below one (web shell: `curl` started by PHP); only for `egress_web`, not sent
    #[serde(skip)]
    pub web: bool,
}

/// Outgoing TCP connections by process and destination (without local ones and without incoming ones on open ports)
pub fn egress(listen_ports: &[u16]) -> Vec<Egress> {
    let conns = tyrosd_detect::net::established();
    if conns.is_empty() {
        return vec![];
    }
    let owners = tyrosd_detect::net::socket_owners();
    let mut agg: BTreeMap<(String, String, u16), (String, u32, bool)> = BTreeMap::new();
    for c in conns {
        if c.remote_is_local() || listen_ports.contains(&c.lport) {
            continue; // incoming connection to a service
        }
        let (comm, exe, web) = match owners.get(&c.inode).and_then(|pid| tyrosd_detect::proc::info(*pid)) {
            Some(i) => {
                let web = is_web_comm(&i.comm) || below_web_server(i.ppid);
                (i.comm, i.exe, web)
            }
            None => ("?".into(), String::new(), false),
        };
        let ip = c.remote().rsplit_once(':').map(|(a, _)| a.to_string()).unwrap_or_default();
        let e = agg.entry((comm, ip, c.rport)).or_insert((exe, 0, web));
        e.1 += 1;
        e.2 |= web;
    }
    let mut out: Vec<Egress> = agg.into_iter().map(|((process, remote, port), (exe, count, web))| Egress { process, exe, remote, port, count, web }).collect();
    out.sort_by(|a, b| b.count.cmp(&a.count));
    out.truncate(200);
    out
}

/// 0.9.21 (`egress_web`): outgoing connections of web server processes (and the PHP they run) to PUBLIC addresses at the moment of the
/// inventory run: how many (`conns`) and to how many different addresses (`dst_distinct`). A snapshot of established connections
/// (`basis: snapshot`), no event stream: short connections between two runs are not seen. No address is sent, only the two numbers.
#[derive(Serialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct EgressWeb {
    pub conns: u32,
    pub dst_distinct: u32,
    /// snapshot (this version); `ebpf` is for a later version with the kernel sensor
    pub basis: String,
}

const WEB_COMMS: &[&str] = &["php-fpm", "php-cgi", "lsphp", "nginx", "apache2", "httpd", "litespeed", "lshttpd", "frankenphp", "caddy", "php"];

fn public_ip(ip: &str) -> bool {
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_unspecified() || a.is_broadcast() || a.octets()[0] == 100 && (64..128).contains(&a.octets()[1])),
        Ok(std::net::IpAddr::V6(a)) => {
            let s0 = a.segments()[0];
            !(a.is_loopback() || a.is_unspecified() || s0 & 0xfe00 == 0xfc00 || s0 & 0xffc0 == 0xfe80 || a.to_ipv4_mapped().is_some_and(|v| v.is_private() || v.is_loopback()))
        }
        Err(_) => false,
    }
}

fn is_web_comm(p: &str) -> bool {
    WEB_COMMS.iter().any(|w| p == *w || p.starts_with(&format!("{w}-")) || (*w == "php" && p.starts_with("php")))
}

/// 0.9.21 (B8): a program started by a web server process (a web shell runs `curl`, `wget`, `sh -c …` below PHP): the parent chain is
/// followed up to 5 steps; the connection then belongs to the web server although its own name is `curl`.
fn below_web_server(mut ppid: u32) -> bool {
    for _ in 0..5 {
        if ppid <= 1 {
            return false;
        }
        let Some(i) = tyrosd_detect::proc::info(ppid) else { return false };
        if is_web_comm(&i.comm) {
            return true;
        }
        ppid = i.ppid;
    }
    false
}

pub fn egress_web(eg: &[Egress]) -> Option<EgressWeb> {
    let mut dst = std::collections::BTreeSet::new();
    let mut conns = 0u32;
    for e in eg {
        if (e.web || is_web_comm(&e.process)) && public_ip(&e.remote) {
            conns = conns.saturating_add(e.count);
            dst.insert(e.remote.clone());
        }
    }
    Some(EgressWeb { conns, dst_distinct: dst.len() as u32, basis: "snapshot".into() })
}

#[cfg(test)]
mod egress_web_tests {
    use super::*;

    fn eg(p: &str, r: &str, n: u32) -> Egress {
        Egress { process: p.into(), exe: String::new(), remote: r.into(), port: 443, count: n, web: false }
    }

    #[test]
    fn counts_only_web_processes_to_public_addresses() {
        let v = vec![
            eg("php-fpm8.3", "198.51.100.5", 3),
            eg("nginx", "203.0.113.9", 1),
            eg("php-fpm8.3", "10.0.0.5", 4),
            eg("php-fpm8.3", "127.0.0.1", 2),
            eg("sshd", "198.51.100.77", 9),
            eg("php-fpm8.3", "198.51.100.5", 2),
            eg("apache2", "2001:db8::1", 1),
            eg("apache2", "fd00::1", 1),
            eg("apache2", "100.64.1.1", 1),
        ];
        let w = egress_web(&v).unwrap();
        assert_eq!((w.conns, w.dst_distinct, w.basis.as_str()), (7, 3, "snapshot"));
        assert_eq!(egress_web(&[]).unwrap().conns, 0);
        // B8: a program below a web process (web shell: curl) counts, one without web parent does not
        let mut shell = eg("curl", "198.51.100.9", 2);
        shell.web = true;
        assert_eq!(egress_web(&[shell, eg("curl", "198.51.100.10", 1)]).unwrap().conns, 2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_magento_and_woocommerce() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        std::fs::create_dir_all(r.join("shop/app/etc")).unwrap();
        std::fs::create_dir_all(r.join("shop/bin")).unwrap();
        std::fs::write(r.join("shop/app/etc/env.php"), "<?php return [];").unwrap();
        std::fs::write(r.join("shop/bin/magento"), "#!/usr/bin/env php").unwrap();
        std::fs::write(r.join("shop/composer.lock"), r#"{"packages":[{"name":"magento/product-community-edition","version":"2.4.7-p3"}]}"#).unwrap();
        std::fs::create_dir_all(r.join("wp/wp-content/plugins/woocommerce")).unwrap();
        std::fs::create_dir_all(r.join("wp/wp-includes")).unwrap();
        std::fs::write(r.join("wp/wp-includes/version.php"), "<?php $wp_version = '6.7.1';").unwrap();
        std::fs::write(r.join("wp/wp-settings.php"), "<?php").unwrap();
        std::fs::write(r.join("wp/wp-content/plugins/woocommerce/woocommerce.php"), "/**\n * Plugin Name: WooCommerce\n * Version: 9.4.2\n */").unwrap();
        let s = shops(&[r.to_string_lossy().into_owned()]);
        assert!(s.iter().any(|x| x.kind == "Magento" && x.version == "2.4.7-p3"), "{s:?}");
        assert!(s.iter().any(|x| x.kind == "WooCommerce" && x.version == "9.4.2"), "{s:?}");
        assert_eq!(s.len(), 2, "WordPress itself is not a shop: {s:?}");
    }
}
