//! Plan B6 / T2-A: self-hosted CI agents other than the GitHub Actions runner (that one stays in `lib.rs::build_runner`,
//! word for word). Same idea: whoever controls the repository / the CI server runs commands on this host.
//!
//! Recognition only from the program name and the command line of a *newly started* process. Short-lived helper calls of
//! the same programs (`gitlab-runner register|status|list|verify`, `buildkite-agent annotate|artifact|meta-data`, the
//! Drone/Jenkins CLI) are no agents and stay silent. Severity of a new agent: medium (decision 10.12.2026; the GitHub
//! runner and the Azure Pipelines agent stay high), raised to critical by the caller for an odd program location or a web
//! server in the chain.


#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Kind {
    /// short id used in the "known" key (`runner|<id>|<exe>`)
    pub id: &'static str,
    /// product name for the title
    pub name: &'static str,
    /// severity of a new agent of this kind (before raising)
    pub sev: &'static str,
}

const fn k(id: &'static str, name: &'static str, sev: &'static str) -> Kind {
    Kind { id, name, sev }
}

fn base(s: &str) -> &str {
    s.trim_end_matches(" (deleted)").rsplit('/').next().unwrap_or(s)
}

/// words of a command line (program name = first word)
fn words(cmdline: &str) -> Vec<&str> {
    cmdline.split_whitespace().collect()
}

fn is_java(exe: &str, comm: &str) -> bool {
    let b = |s: &str| s == "java" || s == "javaw" || s.starts_with("java-") || s.starts_with("java1") || s.starts_with("java2");
    b(exe) || b(comm)
}

/// The CI agent kind of a process (program name `comm`, program file `exe_path`, command line), `None` if it is none or only a
/// helper call. The GitHub runner is not handled here. This file has no dependency on the rest of the crate: the check crate
/// includes the very same source (`#[path]`), so the two never disagree.
pub fn kind_of(comm: &str, exe_path: &str, cmdline: &str) -> Option<Kind> {
    let exe = base(exe_path);
    let w = words(cmdline);
    // program the command line starts with (a wrapper may start the real program: `sh -c gitlab-runner run` is no agent)
    let argv0 = w.first().map(|a| base(a)).unwrap_or("");
    let is = |n: &str| exe == n || comm == n || argv0 == n;
    let args = if w.is_empty() { &w[..] } else { &w[1..] };
    let has = |x: &str| args.contains(&x);
    let low = cmdline.to_ascii_lowercase();

    // Azure Pipelines agent (same origin as the GitHub runner, same severity)
    if ["Agent.Listener", "Agent.Worker"].iter().any(|n| exe == *n || comm == *n) {
        return Some(k("azure", "Azure Pipelines agent", "high"));
    }
    // GitLab Runner: only the long-running `run`/`run-single` (the service unit starts `gitlab-runner run --working-directory …`)
    if is("gitlab-runner") && (has("run") || has("run-single")) {
        const CLI: &[&str] = &["register", "unregister", "status", "list", "verify", "install", "uninstall", "start", "stop", "restart", "exec", "reset-token", "help", "--version", "-v", "artifacts-uploader", "cache-archiver", "cache-extractor"];
        if !args.iter().any(|a| CLI.contains(a)) {
            return Some(k("gitlab", "GitLab Runner", "medium"));
        }
    }
    // Drone runners/agents (the `drone` CLI is no runner)
    if ["drone-runner-docker", "drone-runner-exec", "drone-runner-kube", "drone-runner-ssh", "drone-runner-digitalocean", "drone-agent"].iter().any(|n| is(n)) {
        return Some(k("drone", "Drone runner", "medium"));
    }
    // Woodpecker
    if is("woodpecker-agent") {
        return Some(k("woodpecker", "Woodpecker agent", "medium"));
    }
    // Gitea/Forgejo Actions runner: only the daemon
    if is("act_runner") && has("daemon") {
        return Some(k("act_runner", "Gitea/Forgejo Actions runner", "medium"));
    }
    // Buildkite agent: only `start` (annotate/artifact/meta-data/pipeline are job commands that the agent itself starts)
    if is("buildkite-agent") && has("start") {
        return Some(k("buildkite", "Buildkite agent", "medium"));
    }
    // CircleCI self-hosted runner
    if is("circleci-launch-agent") || is("circleci-runner") {
        return Some(k("circleci", "CircleCI runner", "medium"));
    }
    if is_java(exe, comm) || argv0.starts_with("java") {
        // TeamCity build agent (Launcher/AgentMain below a `buildAgent` folder)
        if low.contains("jetbrains.buildserver.agent.agentmain") || low.contains("jetbrains.buildserver.agent.launcher") || (low.contains("/buildagent/") && low.contains("launcher")) {
            return Some(k("teamcity", "TeamCity agent", "medium"));
        }
        // Bamboo remote agent
        if low.contains("com.atlassian.bamboo.agent.bootstrap") || low.contains("atlassian-bamboo-agent-bootstrap") {
            return Some(k("bamboo", "Bamboo agent", "medium"));
        }
        // Jenkins agent (remoting): never the server (`jenkins.war`)
        if !low.contains("jenkins.war") {
            let remoting = low.contains("hudson.remoting.jnlp.main") || low.contains("hudson.remoting.launcher") || low.contains("remoting.jar") || low.split_whitespace().any(|t| t.ends_with("/agent.jar") || t == "agent.jar" || t.ends_with("/slave.jar") || t == "slave.jar");
            let conn = args.iter().any(|a| matches!(a.to_ascii_lowercase().as_str(), "-url" | "-jnlpurl" | "-workdir" | "-secret" | "-direct" | "-websocket" | "-tunnel" | "-jnlpcredentials"));
            if remoting && conn {
                return Some(k("jenkins-agent", "Jenkins agent", "medium"));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kd(comm: &str, exe: &str, cmd: &str) -> Option<&'static str> {
        kind_of(comm, exe, cmd).map(|k| k.id)
    }

    #[test]
    fn agents_are_recognised() {
        assert_eq!(kd("gitlab-runner", "/usr/bin/gitlab-runner", "gitlab-runner run --working-directory /home/gitlab-runner --config /etc/gitlab-runner/config.toml --service gitlab-runner --user gitlab-runner"), Some("gitlab"));
        assert_eq!(kd("gitlab-runner", "/usr/local/bin/gitlab-runner", "/usr/local/bin/gitlab-runner --debug run"), Some("gitlab"));
        assert_eq!(kd("gitlab-runner", "/usr/bin/gitlab-runner", "gitlab-runner run-single --url x"), Some("gitlab"));
        assert_eq!(kd("drone-runner-docker", "/usr/local/bin/drone-runner-docker", "drone-runner-docker"), Some("drone"));
        assert_eq!(kd("drone-agent", "/bin/drone-agent", "/bin/drone-agent"), Some("drone"));
        assert_eq!(kd("woodpecker-agent", "/usr/local/bin/woodpecker-agent", "woodpecker-agent"), Some("woodpecker"));
        assert_eq!(kd("buildkite-agent", "/usr/bin/buildkite-agent", "buildkite-agent start --token xyz"), Some("buildkite"));
        assert_eq!(kd("buildkite-agent", "/usr/bin/buildkite-agent", "/usr/bin/buildkite-agent start"), Some("buildkite"));
        assert_eq!(kd("act_runner", "/usr/local/bin/act_runner", "act_runner daemon --config config.yaml"), Some("act_runner"));
        assert_eq!(kd("circleci-launch-agent", "/opt/circleci/circleci-launch-agent", "circleci-launch-agent --config /opt/circleci/launch-agent-config.yaml"), Some("circleci"));
        assert_eq!(kd("java", "/usr/bin/java", "java -jar /home/jenkins/remoting.jar -url https://ci.example/ -secret 0123abcd -workDir /home/jenkins"), Some("jenkins-agent"));
        assert_eq!(kd("java", "/usr/lib/jvm/java-17/bin/java", "java -cp agent.jar hudson.remoting.jnlp.Main -headless -url https://ci/ -name n1"), Some("jenkins-agent"));
        assert_eq!(kd("java", "/usr/bin/java", "java -jar slave.jar -jnlpUrl https://ci/computer/n1/jenkins-agent.jnlp"), Some("jenkins-agent"));
        assert_eq!(kd("java", "/usr/bin/java", "java -Xmx64m -classpath /opt/buildAgent/lib/launcher.jar jetbrains.buildServer.agent.Launcher -ea"), Some("teamcity"));
        assert_eq!(kd("java", "/usr/bin/java", "java -cp /opt/buildAgent/plugins/x.jar jetbrains.buildServer.agent.AgentMain"), Some("teamcity"));
        assert_eq!(kd("Agent.Listener", "/home/ci/azagent/bin/Agent.Listener", "/home/ci/azagent/bin/Agent.Listener run"), Some("azure"));
        assert_eq!(kind_of("Agent.Listener", "/x/Agent.Listener", "").unwrap().sev, "high");
        assert_eq!(kind_of("gitlab-runner", "/usr/bin/gitlab-runner", "gitlab-runner run").unwrap().sev, "medium");
    }

    #[test]
    fn helper_calls_and_look_alikes_are_silent() {
        for (comm, exe, cmd) in [
            ("gitlab-runner", "/usr/bin/gitlab-runner", "gitlab-runner register --non-interactive --url https://gitlab.example --registration-token abc"),
            ("gitlab-runner", "/usr/bin/gitlab-runner", "gitlab-runner status"),
            ("gitlab-runner", "/usr/bin/gitlab-runner", "gitlab-runner list"),
            ("gitlab-runner", "/usr/bin/gitlab-runner", "gitlab-runner verify"),
            ("gitlab-runner", "/usr/bin/gitlab-runner", "gitlab-runner restart"),
            ("gitlab-runner", "/usr/bin/gitlab-runner", "gitlab-runner exec docker test"),
            ("gitlab-runner", "/usr/bin/gitlab-runner", "gitlab-runner"),
            ("gitlab-runner", "/usr/bin/gitlab-runner", "gitlab-runner --version"),
            ("buildkite-agent", "/usr/bin/buildkite-agent", "buildkite-agent annotate hello"),
            ("buildkite-agent", "/usr/bin/buildkite-agent", "buildkite-agent artifact upload x"),
            ("buildkite-agent", "/usr/bin/buildkite-agent", "buildkite-agent meta-data get k"),
            ("buildkite-agent", "/usr/bin/buildkite-agent", "buildkite-agent pipeline upload"),
            ("java", "/usr/bin/java", "java -jar /usr/share/java/jenkins.war --httpPort=8080"),
            ("java", "/usr/bin/java", "java -jar /usr/share/java/jenkins.war -url x -workDir y"),
            ("java", "/usr/bin/java", "java -javaagent:/opt/agent.jar -jar app.jar"),
            ("java", "/usr/bin/java", "java -jar /opt/app/agent.jar --port 80"),
            ("java", "/usr/bin/java", "java -jar app.jar"),
            ("drone", "/usr/local/bin/drone", "drone build ls octocat/hello"),
            ("act_runner", "/usr/local/bin/act_runner", "act_runner register --instance x"),
            ("bash", "/usr/bin/bash", "bash -c echo gitlab-runner run"),
            ("sh", "/bin/sh", "sh -c gitlab-runner run"),
            ("vim", "/usr/bin/vim", "vim /etc/gitlab-runner/config.toml"),
            ("less", "/usr/bin/less", "less /var/log/buildkite-agent.log"),
            ("grep", "/usr/bin/grep", "grep drone-agent /etc/passwd"),
            ("node", "/usr/bin/node", "node server.js"),
            ("woodpecker-cli", "/usr/local/bin/woodpecker-cli", "woodpecker-cli exec"),
        ] {
            assert_eq!(kd(comm, exe, cmd), None, "{cmd}");
        }
        assert_eq!(kd("", "", ""), None);
    }

    #[test]
    fn hard_input() {
        let long = "gitlab-runner run ".to_string() + &"x ".repeat(50_000);
        let _ = kind_of("gitlab-runner", "/usr/bin/gitlab-runner", &long);
        let _ = kind_of("\u{0}", "\u{1}/", "\u{2}\u{3}");
    }
}
