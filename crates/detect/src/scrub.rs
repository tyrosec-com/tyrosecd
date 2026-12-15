//! Plan B6: command lines in detection texts must never carry a secret (runner registration tokens, Tailscale auth keys,
//! Cloudflare tunnel tokens, Jenkins agent secrets, `--password …`). `det()` in `lib.rs` runs title and detail through
//! `text()`; the central `redact::redact_text` (token formats, `KEY=value` lines) runs afterwards.
//!
//! Finding (2026-12-11): until now `det()` only cut the text to 1000 characters; `core/src/processor.rs` uses `redact`
//! for file contents only, and neither the agent nor the ingest masks a detection. A GitHub runner started with
//! `--token ghp_…` or `config.sh --token AAA…` would have reached the server in clear text.

use std::sync::OnceLock;

use regex::{Captures, Regex};

const MASK: &str = "***REDACTED***";

/// option names whose value is a secret: any `-`/`--` option that contains one of these words, except file/path/url options
const WORDS: &[&str] = &["token", "secret", "password", "passwd", "authkey", "auth-key", "auth_key", "apikey", "api-key", "api_key", "credentials", "private-key"];

fn opt_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    // 1: leading blank(s)+option name  2: separator (= or blanks)  3: value (quoted or bare)
    // `=value` (any value) or blanks + value that does not start with `-` (the next option is no value)
    R.get_or_init(|| Regex::new(r#"(?i)(^|\s)(--?[a-z][a-z0-9_.-]*)(?:=("[^"]*"|'[^']*'|\S+)|(\s+)("[^"]*"|'[^']*'|[^\s-]\S*))"#).unwrap())
}

fn secret_option(name: &str) -> bool {
    let n = name.trim_start_matches('-').to_ascii_lowercase();
    // `-p <x>`-style short options are not guessed (too many programs use -p for a port)
    if n.len() < 2 {
        return false;
    }
    if ["file", "path", "url", "dir", "name", "id", "host", "user", "username"].iter().any(|s| n.ends_with(s)) && !n.contains("password") {
        return false;
    }
    n == "pass" || WORDS.iter().any(|w| n.contains(w))
}

fn token_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r#"(?x)
            tskey-[A-Za-z0-9_-]{8,}                  # Tailscale auth/api/client keys
          | glrt-[A-Za-z0-9_-]{10,} | glpat-[A-Za-z0-9_-]{10,} | glcbt-[A-Za-z0-9_-]{10,}   # GitLab runner/personal tokens
          | eyJ[A-Za-z0-9_-]{16,}(?:\.[A-Za-z0-9_-]{4,}){0,2}   # base64 JSON (Cloudflare tunnel token, JWT)
          | (?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,} | github_pat_[A-Za-z0-9_]{20,}
          | ngrok_[A-Za-z0-9]{16,} | 2[A-Za-z0-9]{20,}_[A-Za-z0-9]{20,}   # ngrok authtokens
        "#,
        )
        .unwrap()
    })
}

fn positional_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    // `ngrok authtoken <x>`, `ngrok config add-authtoken <x>`, `tailscale up --auth-key …` (handled by the option rule), `zerotier-cli set … `
    R.get_or_init(|| Regex::new(r#"(?i)\b(authtoken|add-authtoken|join-token|registration-token)(\s+)(\S+)"#).unwrap())
}

fn env_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r#"\b([A-Za-z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|AUTHKEY|AUTH_KEY|API_KEY|APIKEY)[A-Za-z0-9_]*)=("[^"]*"|'[^']*'|\S+)"#).unwrap())
}

fn userinfo_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r#"(://[^/\s:@]{1,64}):[^/\s@]{1,256}@"#).unwrap())
}

/// Masks secret values in a command line or in a text that quotes one. The structure stays readable
/// (`--token ***REDACTED***`); the option names are kept so that the reader can see what was set.
pub fn text(s: &str) -> String {
    let t = opt_re().replace_all(s, |c: &Captures| {
        if secret_option(&c[2]) {
            let sep = if c.get(3).is_some() { "=" } else { c.get(4).map_or(" ", |m| m.as_str()) };
            format!("{}{}{}{}", &c[1], &c[2], sep, MASK)
        } else {
            c[0].to_string()
        }
    });
    let t = positional_re().replace_all(&t, |c: &Captures| format!("{}{}{}", &c[1], &c[2], MASK));
    let t = env_re().replace_all(&t, |c: &Captures| format!("{}={}", &c[1], MASK));
    let t = userinfo_re().replace_all(&t, |c: &Captures| format!("{}:{}@", &c[1], MASK));
    let t = token_re().replace_all(&t, MASK);
    // everything the central redaction knows (token formats, `password=` lines …)
    tyrosd_core::redact::redact_text(&t)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean(input: &str, secret: &str) {
        let o = text(input);
        assert!(!o.contains(secret), "secret left in: {o}");
        assert!(o.contains(MASK), "no mask in: {o}");
    }

    #[test]
    fn options_with_secret_values() {
        clean("buildkite-agent start --token xyz123SECRET", "xyz123SECRET");
        clean("buildkite-agent start --token=xyz123SECRET --name x", "xyz123SECRET");
        clean("java -jar /home/jenkins/remoting.jar -url https://ci.example/ -secret 0123abcd4567ef89 -workDir /home/jenkins", "0123abcd4567ef89");
        clean("gitlab-runner register --registration-token GR1348941abcdef --url https://gitlab.example", "GR1348941abcdef");
        clean("./config.sh --url https://github.com/o/r --token AABBCCDDEEFF001122", "AABBCCDDEEFF001122");
        clean("tailscale up --auth-key=tskey-auth-kABC123CNTRL-abcdefghij", "kABC123CNTRL");
        clean("tailscale up --authkey tskey-auth-kABC123CNTRL-abcdefghij", "kABC123CNTRL");
        clean("cloudflared tunnel run --token eyJhIjoiMDEyMzQ1Njc4OWFiY2RlZiIsInQiOiJhYmMifQ", "eyJhIjoi");
        clean("k3s server --token K10abc::server:SUPERSECRET", "SUPERSECRET");
        clean("k3s agent --agent-token=SUPERSECRET", "SUPERSECRET");
        clean("drone-agent --rpc-secret=SUPERSECRET", "SUPERSECRET");
        clean("tool --password 'my secret pass'", "my secret pass");
        clean("tool --api-key \"abc def\"", "abc def");
        clean("tool -password hunter2", "hunter2");
        clean("mysql --password=hunter2 -u root", "hunter2");
        clean("woodpecker-agent --WOODPECKER_AGENT_SECRET=SUPERSECRET", "SUPERSECRET");
    }

    #[test]
    fn positional_and_formats() {
        clean("ngrok authtoken 2abcdefghij1234567890ABCDE_1234567890abcdefghij1234567", "2abcdefghij");
        clean("ngrok config add-authtoken SECRETVALUE123", "SECRETVALUE123");
        clean("sh -c TS_AUTHKEY=tskey-auth-xxxxxxxxxxxx tailscaled", "xxxxxxxxxxxx");
        clean("GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789 run.sh", "ghp_abcdefghij"); // guard:ok
        clean("git clone https://user:SECRETPASS@example.com/r.git", "SECRETPASS");
        clean("RUNNER_TOKEN=glrt-abcdefghij12345 gitlab-runner run", "glrt-abcdefghij12345");
        clean("curl -H 'Authorization: Bearer x' --token tskey-client-abcdefgh12345", "tskey-client");
    }

    #[test]
    fn plain_command_lines_stay_unchanged() {
        for c in [
            "gitlab-runner run --working-directory /home/gitlab-runner --config /etc/gitlab-runner/config.toml --service gitlab-runner --user gitlab-runner",
            "/home/gh/actions-runner/bin/Runner.Listener run --startuptype service",
            "tailscaled --state=/var/lib/tailscale/tailscaled.state --socket=/run/tailscale/tailscaled.sock --port=41641",
            "tailscale up --ssh --advertise-exit-node --hostname=web1",
            "zerotier-one -d",
            "cloudflared tunnel run mytunnel --config /etc/cloudflared/config.yml",
            "java -jar /usr/share/java/jenkins.war --httpPort=8080",
            "buildkite-agent start --spawn 4 --name build-%n",
            "k3s server --write-kubeconfig-mode 644 --token-file /etc/k3s/token",
            "ssh -i /home/u/.ssh/id_ed25519 -p 22 host",
            "bash -c ls -l /tmp",
            "etcd --client-cert-auth=true --key-file=/etc/kubernetes/pki/etcd/server.key",
        ] {
            assert_eq!(text(c), c, "changed: {c}");
        }
    }

    #[test]
    fn robust_against_odd_input() {
        assert_eq!(text(""), "");
        let _ = text(&"--token ".repeat(5000));
        let _ = text(&"a=".repeat(10000));
        let _ = text("--token");
        let _ = text("\u{0}\u{1}--secret\u{2}x");
        assert_eq!(text("--secret"), "--secret");
    }
}
