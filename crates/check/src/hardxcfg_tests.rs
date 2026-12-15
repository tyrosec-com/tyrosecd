//! Tests of `hardxcfg` (fixtures: file trees below a temporary folder)

use super::*;
use crate::hardx::tests::{names, tree};

fn ssh_hits(conf: &str, extra: &[(&str, &str)]) -> Vec<Hit> {
    let mut files = vec![("/etc/ssh/sshd_config", conf)];
    files.extend_from_slice(extra);
    let (_d, e) = tree(&files);
    ssh(&e)
}

#[test]
fn ssh_time_values() {
    assert_eq!(ssh_seconds("120"), Some(120));
    assert_eq!(ssh_seconds("2m"), Some(120));
    assert_eq!(ssh_seconds("1m30s"), Some(90));
    assert_eq!(ssh_seconds("1h"), Some(3600));
    assert_eq!(ssh_seconds("0"), Some(0));
    assert_eq!(ssh_seconds("abc"), None);
    assert_eq!(ssh_seconds("5x"), None);
}

#[test]
fn ssh_default_debian_config_is_quiet_except_x11() {
    let debian = "Include /etc/ssh/sshd_config.d/*.conf\n#Port 22\nKbdInteractiveAuthentication no\nUsePAM yes\nX11Forwarding yes\nPrintMotd no\nAcceptEnv LANG LC_*\nSubsystem sftp /usr/lib/openssh/sftp-server\n";
    assert_eq!(names(&ssh_hits(debian, &[])), vec!["hint_ssh_forwarding"]);
    let ubuntu_style = "Include /etc/ssh/sshd_config.d/*.conf\nKbdInteractiveAuthentication no\nUsePAM yes\nX11Forwarding no\n";
    assert!(ssh_hits(ubuntu_style, &[]).is_empty());
    assert!(ssh_hits("", &[]).is_empty());
}

#[test]
fn ssh_limits() {
    assert_eq!(names(&ssh_hits("MaxAuthTries 10\n", &[])), vec!["hint_ssh_limits"]);
    assert!(ssh_hits("MaxAuthTries 6\nLoginGraceTime 2m\n", &[]).is_empty());
    assert!(ssh_hits("MaxAuthTries 3\nLoginGraceTime 30\n", &[]).is_empty());
    let h = ssh_hits("LoginGraceTime 0\n", &[]);
    assert_eq!(names(&h), vec!["hint_ssh_limits"]);
    assert!(h[0].title.contains("LoginGraceTime 0"));
    assert_eq!(names(&ssh_hits("LoginGraceTime 10m\n", &[])), vec!["hint_ssh_limits"]);
    assert_eq!(names(&ssh_hits("maxauthtries=20\n", &[])), vec!["hint_ssh_limits"], "case and = form");
    // a comment is nothing, garbage is nothing
    assert!(ssh_hits("# MaxAuthTries 20\nMaxAuthTries many\n", &[]).is_empty());
}

#[test]
fn ssh_first_value_wins_and_match_is_conditional() {
    // sshd uses the first value: the later, higher value is ignored
    assert!(ssh_hits("MaxAuthTries 3\nMaxAuthTries 20\n", &[]).is_empty());
    // a Match block applies to certain users only: not judged globally
    assert!(ssh_hits("Match User backup\n  MaxAuthTries 20\n  X11Forwarding yes\n", &[]).is_empty());
    // global setting before the Match block counts
    assert_eq!(names(&ssh_hits("MaxAuthTries 20\nMatch User backup\n  MaxAuthTries 2\n", &[])), vec!["hint_ssh_limits"]);
    // Include: the drop-in comes first (Debian/Ubuntu layout) and wins
    let inc = "Include /etc/ssh/sshd_config.d/*.conf\nX11Forwarding yes\n";
    assert!(ssh_hits(inc, &[("/etc/ssh/sshd_config.d/10-hardening.conf", "X11Forwarding no\n")]).is_empty());
    assert_eq!(names(&ssh_hits(inc, &[("/etc/ssh/sshd_config.d/50-cloud.conf", "GatewayPorts yes\n")])), vec!["hint_ssh_forwarding"]);
    // a backup file is not read
    assert!(ssh_hits(inc.replace("X11Forwarding yes", "").as_str(), &[("/etc/ssh/sshd_config.d/50.conf.bak", "X11Forwarding yes\n")]).is_empty());
    // an include loop ends
    let (_d, e) = tree(&[("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config\nMaxAuthTries 9\n")]);
    assert_eq!(names(&ssh(&e)), vec!["hint_ssh_limits"]);
}

#[test]
fn ssh_forwarding() {
    assert_eq!(names(&ssh_hits("GatewayPorts yes\n", &[])), vec!["hint_ssh_forwarding"]);
    assert_eq!(names(&ssh_hits("GatewayPorts clientspecified\n", &[])), vec!["hint_ssh_forwarding"]);
    assert!(ssh_hits("GatewayPorts no\nPermitTunnel no\nX11Forwarding no\nAllowTcpForwarding yes\n", &[]).is_empty());
    assert_eq!(names(&ssh_hits("PermitTunnel point-to-point\n", &[])), vec!["hint_ssh_forwarding"]);
}

#[test]
fn ssh_crypto() {
    assert_eq!(weak_ssh_algos("ciphers", "aes256-ctr,3des-cbc,aes128-cbc"), vec!["3des-cbc", "aes128-cbc"]);
    assert!(weak_ssh_algos("ciphers", "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr").is_empty());
    assert!(weak_ssh_algos("ciphers", "-3des-cbc,-aes128-cbc").is_empty(), "removals are the good case");
    assert_eq!(weak_ssh_algos("ciphers", "+aes128-cbc"), vec!["aes128-cbc"]);
    assert_eq!(weak_ssh_algos("macs", "hmac-sha2-256,hmac-md5,umac-64@openssh.com"), vec!["hmac-md5", "umac-64@openssh.com"]);
    assert!(weak_ssh_algos("macs", "hmac-sha1,hmac-sha2-512-etm@openssh.com").is_empty());
    assert_eq!(weak_ssh_algos("kex", "curve25519-sha256,diffie-hellman-group1-sha1"), vec!["diffie-hellman-group1-sha1"]);
    assert!(weak_ssh_algos("kex", "diffie-hellman-group14-sha256,diffie-hellman-group16-sha512").is_empty());
    let h = ssh_hits("Ciphers aes256-ctr,3des-cbc\nKexAlgorithms curve25519-sha256\n", &[]);
    assert_eq!(names(&h), vec!["hint_ssh_crypto"]);
    assert!(h[0].title.contains("3des-cbc"));
    assert!(ssh_hits("Ciphers aes256-gcm@openssh.com\nMACs hmac-sha2-256\n", &[]).is_empty());
    assert_eq!(names(&ssh_hits("Protocol 2,1\n", &[])), vec!["hint_ssh_crypto"]);
    assert!(ssh_hits("Protocol 2\n", &[]).is_empty());
}

#[test]
fn ssh_legacy_auth() {
    assert_eq!(names(&ssh_hits("PermitEmptyPasswords yes\n", &[])), vec!["hint_ssh_legacy_auth"]);
    assert_eq!(names(&ssh_hits("HostbasedAuthentication yes\n", &[])), vec!["hint_ssh_legacy_auth"]);
    assert_eq!(names(&ssh_hits("IgnoreRhosts no\n", &[])), vec!["hint_ssh_legacy_auth"]);
    assert_eq!(names(&ssh_hits("StrictModes no\n", &[])), vec!["hint_ssh_legacy_auth"]);
    assert_eq!(names(&ssh_hits("PermitUserEnvironment yes\n", &[])), vec!["hint_ssh_legacy_auth"]);
    assert!(ssh_hits("PermitEmptyPasswords no\nHostbasedAuthentication no\nIgnoreRhosts yes\nStrictModes yes\nPermitUserEnvironment no\n", &[]).is_empty());
}

// ---- web server cipher lists
fn web(files: &[(&str, &str)]) -> Vec<Hit> {
    let (_d, e) = tree(files);
    web_ciphers(&e)
}

#[test]
fn cipher_tokens() {
    assert!(weak_ciphers("HIGH:!aNULL:!MD5:!3DES:!RC4").is_empty());
    assert!(weak_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES128-GCM-SHA256").is_empty());
    assert!(weak_ciphers("HIGH:MEDIUM:!aNULL:!MD5:!SEED:!IDEA").is_empty(), "CentOS 7 default");
    assert!(weak_ciphers("ALL:!ADH:!EXPORT:!SSLv2:RC4+RSA:+HIGH:+MEDIUM:+LOW").contains(&"LOW".to_string()));
    assert_eq!(weak_ciphers("ECDHE-RSA-AES128-SHA:RC4-SHA:DES-CBC3-SHA"), vec!["RC4-SHA", "DES-CBC3-SHA"]);
    assert_eq!(weak_ciphers("AES128:NULL:aNULL"), vec!["NULL", "ANULL"]);
}

#[test]
fn web_ciphers_cases() {
    let h = web(&[("/etc/nginx/nginx.conf", "http {\n  ssl_ciphers 'ECDHE-RSA-AES128-SHA:RC4-SHA';\n}\n")]);
    assert_eq!(names(&h), vec!["hint_web_ciphers"]);
    assert_eq!(h[0].path, "/etc/nginx/nginx.conf");
    assert!(h[0].title.ends_with("nginx"));
    assert!(web(&[("/etc/nginx/nginx.conf", "http {\n  ssl_ciphers HIGH:!aNULL:!MD5;\n  # ssl_ciphers RC4;\n}\n")]).is_empty());
    let h = web(&[("/etc/apache2/mods-enabled/ssl.conf", "SSLCipherSuite ALL:EXPORT40\n"), ("/etc/apache2/mods-available/ssl.conf", "SSLCipherSuite RC4\n")]);
    assert_eq!(names(&h), vec!["hint_web_ciphers"]);
    assert_eq!(h[0].path, "/etc/apache2/mods-enabled/ssl.conf", "available-but-disabled files are not read");
    assert_eq!(names(&web(&[("/etc/httpd/conf.d/ssl.conf", "SSLCipherSuite HIGH:3DES\n")])), vec!["hint_web_ciphers"]);
    assert!(web(&[("/etc/httpd/conf.d/ssl.conf", "SSLCipherSuite HIGH:MEDIUM:!aNULL:!MD5\n")]).is_empty());
    assert!(web(&[("/etc/hostname", "x")]).is_empty());
}

// ---- MySQL / MariaDB
fn my(files: &[(&str, &str)]) -> Vec<Hit> {
    let (_d, e) = tree(files);
    mysql_file(&e)
}

#[test]
fn mysql_file_cases() {
    assert_eq!(names(&my(&[("/etc/mysql/mariadb.conf.d/50-server.cnf", "[mysqld]\nlocal-infile = 1\n")])), vec!["hint_mysql_file"]);
    assert_eq!(names(&my(&[("/etc/my.cnf", "[mysqld]\nsecure_file_priv=\"\"\n")])), vec!["hint_mysql_file"]);
    assert_eq!(names(&my(&[("/etc/my.cnf.d/server.cnf", "[mysqld]\nlocal_infile=ON\n")])), vec!["hint_mysql_file"]);
    let h = my(&[("/etc/my.cnf", "[mysqld]\nlocal_infile=1\nsecure-file-priv=\n")]);
    assert_eq!(h.len(), 1);
    assert!(h[0].detail.contains("local_infile is on") && h[0].detail.contains("secure_file_priv is empty"), "{}", h[0].detail);
    assert!(my(&[("/etc/my.cnf", "[mysqld]\nlocal_infile=0\nsecure_file_priv=/var/lib/mysql-files\n")]).is_empty());
    assert!(my(&[("/etc/my.cnf", "[mysqld]\n# local-infile=1\n")]).is_empty());
    // the client section is not the server
    assert!(my(&[("/etc/my.cnf", "[client]\nlocal-infile=1\n[mysql]\nlocal-infile=1\n")]).is_empty());
    assert!(my(&[("/etc/hostname", "x")]).is_empty());
}

// ---- SNMP
fn snmp(conf: &str) -> Vec<Hit> {
    let (_d, e) = tree(&[("/etc/snmp/snmpd.conf", conf)]);
    snmp_community(&e)
}

#[test]
fn snmp_cases() {
    assert_eq!(names(&snmp("rocommunity public default -V systemonly\n")), vec!["hint_snmp_community"]);
    assert_eq!(names(&snmp("rwcommunity private\n")), vec!["hint_snmp_community"]);
    assert_eq!(names(&snmp("com2sec notConfigUser default public\n")), vec!["hint_snmp_community"]);
    assert!(snmp("rocommunity public localhost\n").is_empty(), "local only");
    assert!(snmp("rocommunity public 127.0.0.1\n").is_empty());
    assert!(snmp("rocommunity Xk93-long-random 10.0.0.5\ncreateUser admin SHA pw\n").is_empty());
    assert!(snmp("#rocommunity public\n").is_empty());
    let (_d, e) = tree(&[("/etc/hostname", "x")]);
    assert!(snmp_community(&e).is_empty());
}
