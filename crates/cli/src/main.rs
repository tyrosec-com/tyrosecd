//! tyrosd – agent CLI
//!
//! Product:     enroll | run | check | probe
//! Diagnostics: watch (local, without central server) | scan | diff-test

mod actions;
mod atrest;
mod credaccess;
mod decoy;
mod execguard;
mod commands;
mod isolate;
mod keepout;
mod procs;
mod sshapproval;
mod harden;
mod monitor;
mod selfguard;
mod unitlimits;
mod yara_rules;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use monitor::{install_signal_handler, log, BackendChoice, Monitor, MonitorOpts, STOP};
use tyrosd_core::hash::Algo;
use tyrosd_core::policy::Policy;
use tyrosd_core::sink::{JsonlSink, MultiSink, Sink};
use tyrosd_core::state::State;
use tyrosd_core::Processor;
use tyrosd_proto as pb;
use tyrosd_source_scan::ScanConfig;
use tyrosd_transport::{client::Client, sender, sink::SpoolSink, update, AgentConfig, Spool};

const DEFAULT_CONFIG: &str = "/etc/tyrosecd/agent.toml";

#[derive(Parser)]
#[command(name = "tyrosecd", version = update::AGENT_VERSION, about = "tyrosecd – Linux server guard (agent)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum BackendArg {
    Auto,
    Fanotify,
    Inotify,
    None,
}

impl From<BackendArg> for BackendChoice {
    fn from(b: BackendArg) -> Self {
        match b {
            BackendArg::Auto => BackendChoice::Auto,
            BackendArg::Fanotify => BackendChoice::Fanotify,
            BackendArg::Inotify => BackendChoice::Inotify,
            BackendArg::None => BackendChoice::None,
        }
    }
}

#[derive(clap::Args, Clone)]
struct Common {
    /// Events as JSON lines (file, or - for stdout)
    #[arg(long, default_value = "/var/log/tyrosd-spike/events.jsonl")]
    events_out: String,
    /// Budget for stored content (diff base, compressed) in MB
    #[arg(long, default_value_t = 500)]
    cache_mb: u64,
    /// State file (embedded database: hashes, metadata, diff base)
    #[arg(long, default_value = "/var/lib/tyrosd-spike/state.redb")]
    state: String,
    /// RAM cache of the state file in MB
    #[arg(long, default_value_t = 16)]
    state_cache_mb: usize,
    /// sha256 | blake3
    #[arg(long, default_value = "sha256")]
    hash: Algo,
    /// additional policy rules (JSON: {"rules":[{"glob":"…","mode":"full"}]})
    #[arg(long)]
    policy: Option<String>,
    /// Write diff text (truncated) into events
    #[arg(long)]
    emit_diff: bool,
    /// Scan threads (0 = automatic: half of the CPU cores, at least 1)
    #[arg(long, default_value_t = 0)]
    threads: usize,
    /// Scan read limit in MB/s (0 = off)
    #[arg(long, default_value_t = 0)]
    rate_mb: u64,
    /// Scan with IO class idle + nice
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    low_prio: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Enroll with the central server (one-time token from the web interface)
    Enroll {
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        token: Option<String>,
        /// Read the token from a file (recommended; does not appear in the process list).
        /// Otherwise env TYROSD_TOKEN or stdin
        #[arg(long)]
        token_file: Option<String>,
        /// CA file for the server certificate (self-hosted/test only)
        #[arg(long)]
        server_ca: Option<String>,
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: String,
        #[arg(long)]
        data_dir: Option<String>,
    },
    /// Agent service: monitoring, scans, metrics, sending to the central server
    Run {
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: String,
    },
    /// Real-time monitoring, local only (diagnostics, without central server)
    Watch {
        #[arg(long, default_value = "auto")]
        backend: BackendArg,
        /// Roots for events (default: /)
        #[arg(long = "root")]
        roots: Vec<String>,
        /// Roots for the scan (default: profile directories)
        #[arg(long = "scan-root")]
        scan_roots: Vec<String>,
        /// Seconds between reconciliation scans (0 = only at startup)
        #[arg(long, default_value_t = 21600)]
        scan_interval: u64,
        /// No scan at startup
        #[arg(long)]
        no_start_scan: bool,
        #[arg(long, default_value_t = 300)]
        debounce_ms: u64,
        /// Unbounded fanotify queue (kernel memory grows if the agent hangs – for tests only).
        /// Default: bounded (16,384 events); on overflow a notice + reconciliation scan
        #[arg(long)]
        unlimited_queue: bool,
        #[command(flatten)]
        c: Common,
    },
    /// One-time reconciliation scan (baseline if no state exists)
    Scan {
        #[arg(long = "root")]
        roots: Vec<String>,
        /// Re-hash all files
        #[arg(long)]
        full_hash: bool,
        #[command(flatten)]
        c: Common,
    },
    /// Compromise check (without central server)
    Check {
        /// Webroots (default: automatic)
        #[arg(long = "webroot")]
        webroots: Vec<String>,
        /// Without queries to WordPress.org
        #[arg(long)]
        offline: bool,
        /// System root (e.g. a mounted image)
        #[arg(long, default_value = "/")]
        sysroot: String,
        /// JSON report
        #[arg(long)]
        json_out: Option<String>,
        #[arg(long, default_value_t = 90)]
        days: i64,
        #[arg(long)]
        skip_suid_scan: bool,
        #[arg(long, default_value_t = 40)]
        max_findings: usize,
    },
    /// Deploy window: mark changes until `end` (or expiry) as deploy
    Deploy {
        #[command(subcommand)]
        action: DeployCmd,
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: String,
    },
    /// Check/install updates (only signed, higher versions)
    Update {
        /// Release source (default: update_base from the configuration)
        #[arg(long)]
        base: Option<String>,
        /// only check, do not install
        #[arg(long)]
        check: bool,
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: String,
    },
    /// Enable/disable actions from the central server (restore, quarantine, block IP)
    Actions {
        #[command(subcommand)]
        action: ActionsCmd,
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: String,
    },
    /// Safe mode: switch off every active rule (execution guard, held processes, isolation, IP blocks, SSH
    /// approval) – e.g. from the hoster's console when the central server is unreachable. Stays on until `off`.
    SafeMode {
        /// on | off | status
        action: String,
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: String,
    },
    /// Called by PAM (pam_exec, account phase) for SSH logins when SSH approval is enabled: asks the agent
    PamCheck {
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: String,
    },
    /// Overview of every command an admin types on the server, each with how to undo it
    Commands,
    /// Access logs for web attack detection: list (what is read, web servers seen) | add PATH… | remove PATH…
    Weblog {
        #[command(subcommand)]
        action: WeblogCmd,
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: String,
    },
    /// SSH approval by phone: enable | disable | status | allow-user/remove-user <name> | allow-net/remove-net <net>
    SshApproval {
        action: String,
        value: Option<String>,
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: String,
    },
    /// Phones for SSH approval: list | add <code> | remove <code>
    Devices {
        #[arg(default_value = "list")]
        action: String,
        code: Option<String>,
        #[arg(long, default_value = DEFAULT_CONFIG)]
        config: String,
    },
    /// Show the server inventory: services, processes, open ports, firewall
    Inventory {
        /// output as JSON
        #[arg(long)]
        json: bool,
    },
    /// System capabilities (backend matrix)
    Probe,
    /// internal: one run of the scan of existing files (started by the agent as a child process)
    #[command(name = "atrest-child", hide = true)]
    AtrestChild {
        #[arg(long)]
        data_dir: String,
        #[arg(long, default_value = "")]
        cursor: String,
        #[arg(long = "root")]
        roots: Vec<String>,
        #[arg(long, default_value_t = atrest::MAX_FILES)]
        max_files: u64,
        #[arg(long, default_value_t = atrest::MAX_ENTRIES)]
        max_entries: u64,
        #[arg(long, default_value_t = atrest::MAX_SECS)]
        max_secs: u64,
        #[arg(long, default_value_t = atrest::DUTY_PCT)]
        duty: u8,
        /// do not set resource limits (measurements only)
        #[arg(long)]
        no_limits: bool,
    },
    /// Diff + patch round trip of two files
    DiffTest { old: String, new: String },
}

#[derive(Subcommand)]
enum ActionsCmd {
    /// enable (if omitted: restore, quarantine, block_ip)
    Enable {
        kinds: Vec<String>,
        /// additional folder (besides the detected webroots) in which restoring is allowed (can be repeated)
        #[arg(long = "path")]
        paths: Vec<String>,
    },
    /// disable again (if omitted: all)
    Disable { kinds: Vec<String> },
    /// show enabled actions
    Status,
    /// rewrite the systemd drop-in (write permission for the webroots), e.g. after new webroots or updates
    Refresh,
}

#[derive(Subcommand)]
enum WeblogCmd {
    /// show the access logs the agent reads and the web servers it sees
    List,
    /// read an access log the agent does not find by itself (e.g. a web server built into its own folder)
    Add { paths: Vec<String> },
    /// stop reading a log added with `add`
    Remove { paths: Vec<String> },
}

#[derive(Subcommand)]
enum DeployCmd {
    /// Deploy starts (e.g. in CI before `rsync`/`git pull`)
    Start {
        #[arg(long, default_value = "deploy")]
        label: String,
        /// the window ends automatically after this many minutes at the latest
        #[arg(long, default_value_t = 30)]
        minutes: u64,
        /// only these paths (default: all)
        #[arg(long = "path")]
        paths: Vec<String>,
    },
    /// Deploy finished
    End,
}

/// Enrollment token: --token-file, env TYROSD_TOKEN, stdin – or (deprecated, visible in the process list) --token
fn enroll_token(token: Option<String>, token_file: Option<String>) -> Result<String> {
    let t = if let Some(f) = token_file {
        std::fs::read_to_string(&f).with_context(|| f.clone())?
    } else if let Some(t) = token {
        log("Note: --token is visible in the process list – better use --token-file=… or the TYROSD_TOKEN environment variable");
        t
    } else if let Ok(t) = std::env::var("TYROSD_TOKEN") {
        t
    } else {
        use std::io::IsTerminal;
        if std::io::stdin().is_terminal() {
            eprint!("Token: ");
        }
        let mut s = String::new();
        std::io::stdin().read_line(&mut s)?;
        s
    };
    let t = t.trim().to_string();
    if t.is_empty() {
        bail!("Token missing (--token-file=…, TYROSD_TOKEN environment variable or via stdin)");
    }
    Ok(t)
}

fn deploy_marker(config: &str) -> String {
    let dir = AgentConfig::load(config).map(|c| c.data_dir).unwrap_or_else(|_| "/var/lib/tyrosecd".into());
    format!("{dir}/deploy.json")
}

fn default_scan_roots() -> Vec<String> {
    [
        "/etc", "/root", "/home", "/var/www", "/srv", "/var/spool/cron", "/usr/local", "/opt", "/tmp", "/var/tmp", "/dev/shm",
        "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/lib/systemd/system", "/lib/systemd/system", "/boot",
    ]
    .iter()
    .filter(|p| std::path::Path::new(p).exists())
    // /bin → /usr/bin: not twice with merged /usr
    .filter(|p| !std::fs::symlink_metadata(p).map(|m| m.file_type().is_symlink()).unwrap_or(false))
    .map(|s| s.to_string())
    .collect()
}

fn auto_threads(n: usize) -> usize {
    if n > 0 {
        n
    } else {
        // at most 4: the unit allows 64 tasks (TasksMax) and the agent already runs ~45 threads – on hosts with many
        // cores the scan pool used to exceed the limit (thread creation fails, std::thread::spawn would abort)
        std::thread::available_parallelism().map(|n| (n.get() / 2).clamp(1, 4)).unwrap_or(1)
    }
}

fn processor(c: &Common) -> Result<Arc<Processor>> {
    let policy = match &c.policy {
        Some(p) => Policy::from_file(p)?,
        None => Policy::default_policy(),
    };
    let state = State::open(&c.state, c.state_cache_mb, c.cache_mb * 1024 * 1024).context("state file")?;
    let sink = JsonlSink::open(Some(&c.events_out))?;
    let mut p = Processor::new(Arc::new(policy), state, Box::new(sink), c.hash);
    p.emit_diff = c.emit_diff;
    p.deploy = Some(tyrosd_core::deploy::DeployWindow::new("/var/lib/tyrosd-spike/deploy.json"));
    Ok(Arc::new(p))
}

fn scan_cfg(c: &Common, roots: Vec<String>, full_hash: bool) -> ScanConfig {
    ScanConfig {
        roots,
        threads: auto_threads(c.threads),
        rate_mb_s: if c.rate_mb == 0 { None } else { Some(c.rate_mb) },
        low_prio: c.low_prio,
        one_fs: false,
        full_hash,
        unknown_since: None,
        max_depth: None,
        note: None,
        pace: Default::default(),
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Probe => probe(),
        Cmd::AtrestChild { data_dir, cursor, roots, max_files, max_entries, max_secs, duty, no_limits } => {
            let o = atrest::Opts { roots, cursor, max_files, max_entries, max_secs, duty_pct: duty.clamp(1, 100), max_bytes: atrest::MAX_BYTES };
            std::process::exit(atrest::child_main(&data_dir, o, !no_limits));
        }
        Cmd::DiffTest { old, new } => {
            let a = std::fs::read(&old)?;
            let b = std::fs::read(&new)?;
            let d = tyrosd_core::diff::make_patch(&a, &b);
            let r = tyrosd_core::diff::apply_patch(&a, &d.patch)?;
            print!("{}", String::from_utf8_lossy(&d.patch));
            let ok = r == b;
            eprintln!("changed lines: {} · patch {} B · round trip: {}", d.changed_lines, d.patch.len(), if ok { "OK" } else { "ERROR" });
            std::process::exit(if ok { 0 } else { 1 });
        }
        Cmd::Check { webroots, offline, sysroot, json_out, days, skip_suid_scan, max_findings } => {
            let cfg = tyrosd_check::CheckConfig { sysroot, webroots, offline, timeline_days: days, skip_suid_scan, skip_dpkg_verify: false, state_dir: None };
            let report = tyrosd_check::run(cfg);
            print!("{}", tyrosd_check::render_text(&report, max_findings));
            if let Some(p) = json_out {
                std::fs::write(&p, serde_json::to_vec_pretty(&report)?)?;
                log(format!("JSON report: {p}"));
            }
            let worst = report.findings.iter().map(|f| f.severity).max();
            std::process::exit(match worst {
                Some(tyrosd_check::Severity::Critical) => 3,
                Some(tyrosd_check::Severity::High) => 2,
                Some(tyrosd_check::Severity::Medium) => 1,
                _ => 0,
            });
        }
        Cmd::Scan { roots, full_hash, c } => {
            let proc = processor(&c)?;
            let roots = if roots.is_empty() { default_scan_roots() } else { roots };
            let rep = tyrosd_source_scan::scan(&scan_cfg(&c, roots, full_hash), &proc)?;
            let mut v = serde_json::to_value(&rep)?;
            v["processor"] = serde_json::to_value(&*proc.stats.lock().unwrap())?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(())
        }
        Cmd::Watch { backend, roots, scan_roots, scan_interval, no_start_scan, debounce_ms, unlimited_queue, c } => {
            let proc = processor(&c)?;
            let roots = if roots.is_empty() { vec!["/".to_string()] } else { roots };
            let scan_roots = if scan_roots.is_empty() { default_scan_roots() } else { scan_roots };
            install_signal_handler();
            let mon = Monitor::start(
                proc,
                MonitorOpts {
                    backend: backend.into(),
                    roots,
                    scan: scan_cfg(&c, scan_roots, false),
                    scan_interval: if scan_interval == 0 { Duration::from_secs(u64::MAX / 4) } else { Duration::from_secs(scan_interval) },
                    start_scan: !no_start_scan,
                    debounce: Duration::from_millis(debounce_ms),
                    unlimited_queue,
                },
            )?;
            log(format!("Backend: {} · Events → {}", mon.backend, c.events_out));
            mon.run_until_stop()
        }
        Cmd::Enroll { server, token, token_file, server_ca, config, data_dir } => {
            let token = enroll_token(token, token_file)?;
            let mut cfg = if std::path::Path::new(&config).exists() {
                AgentConfig::load(&config)?
            } else {
                let Some(s) = server.clone() else { bail!("--server missing (no configuration present)") };
                toml::from_str::<AgentConfig>(&format!("server = {s:?}"))?
            };
            if let Some(s) = server {
                cfg.server = s;
            }
            if let Some(d) = data_dir {
                cfg.data_dir = d;
            }
            let ca = match server_ca {
                Some(p) => Some(std::fs::read_to_string(&p).with_context(|| p.clone())?),
                None => None,
            };
            tyrosd_transport::enroll::enroll(&mut cfg, &token, ca, &config)?;
            log(format!("Configuration: {config} · start with: tyrosecd run"));
            Ok(())
        }
        Cmd::Run { config } => run_agent(&config),
        Cmd::Inventory { json } => {
            let inv = tyrosd_inventory::collect();
            if json {
                println!("{}", serde_json::to_string_pretty(&inv)?);
                return Ok(());
            }
            let f = &inv.firewall;
            println!("Firewall: {} · active {} · incoming {} · allowed ports {:?} · {} rules", f.backend, f.active, f.input_policy, f.allowed_ports, f.rules);
            println!("\nOpen ports:");
            for l in &inv.listeners {
                let fw = match l.firewall.as_str() {
                    "blocked" => " (blocked by host firewall)",
                    "allowed" => " (reachable from outside unless a hosting provider firewall blocks it)",
                    _ => "",
                };
                println!("  {:>5}/{:<4} {:<40} {:<8} {}{}", l.port, l.proto, l.addr, l.scope, l.process, fw);
            }
            println!("\nProcesses (by RAM):");
            for p in inv.processes.iter().take(40) {
                println!("  {:<26} {:>3}× {:>6} MB  {:<20} {}", p.app, p.count, p.rss_mb, p.users.join(","), p.exe);
            }
            let w = &inv.web;
            println!(
                "\nWeb servers: {} · access logs read: {}{}",
                if w.servers.is_empty() { "none seen".to_string() } else { w.servers.iter().map(|s| format!("{} ({} logs)", s.exe, s.logs)).collect::<Vec<_>>().join(", ") },
                w.logs,
                if w.logs == 0 && !w.servers.is_empty() { " – web attacks are not detected; see tyrosecd weblog list" } else { "" }
            );
            println!("\nRunning services: {}", inv.services.iter().map(|s| s.unit.trim_end_matches(".service")).collect::<Vec<_>>().join(", "));
            let sw = &inv.software;
            let mut by: std::collections::BTreeMap<&str, usize> = Default::default();
            for p in &sw.packages {
                *by.entry(p.source.as_str()).or_default() += 1;
            }
            println!("\nSoftware ({}): {}", if sw.os_ecosystem.is_empty() { "distribution unknown" } else { &sw.os_ecosystem }, by.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(" · "));
            for p in sw.packages.iter().filter(|p| p.source != "pkg") {
                println!("  {:<10} {:<40} {:<16} {}", p.source, p.name, p.version, p.location);
            }
            Ok(())
        }
        Cmd::Update { base, check, config } => {
            let cfg = AgentConfig::load(&config).ok();
            let base = base
                .or_else(|| cfg.as_ref().and_then(|c| c.update_base.clone()))
                .ok_or_else(|| anyhow::anyhow!("--base missing (no update_base in the configuration)"))?;
            log(format!("installed: {} · source {base}", update::AGENT_VERSION));
            let dd = cfg.as_ref().map(|c| c.data_dir.clone()).unwrap_or_else(|| "/var/lib/tyrosecd".into());
            match update::check(&base, &dd)? {
                None => log("no newer signed version"),
                Some(m) if check => log(format!("available: {} (signature valid)", m.version)),
                Some(m) => {
                    update::apply(&base, &m, &dd)?;
                    log(format!("Update to {} installed – now run: systemctl restart tyrosecd", m.version));
                }
            }
            Ok(())
        }
        Cmd::PamCheck { config } => {
            let dd = AgentConfig::load(&config).map(|c| c.data_dir).unwrap_or_else(|_| "/var/lib/tyrosecd".into());
            std::process::exit(sshapproval::pam_check(&dd));
        }
        Cmd::Commands => {
            print!("{}", commands::OVERVIEW);
            Ok(())
        }
        Cmd::Weblog { action, config } => weblog_cli(action, &config),
        Cmd::SshApproval { action, value, config } => {
            let dd = AgentConfig::load(&config).map(|c| c.data_dir).unwrap_or_else(|_| "/var/lib/tyrosecd".into());
            sshapproval::cli(&dd, &action, value.as_deref())
        }
        Cmd::Devices { action, code, config } => {
            let dd = AgentConfig::load(&config).map(|c| c.data_dir).unwrap_or_else(|_| "/var/lib/tyrosecd".into());
            sshapproval::devices(&dd, &action, code.as_deref())
        }
        Cmd::SafeMode { action, config } => {
            let dd = AgentConfig::load(&config).map(|c| c.data_dir).unwrap_or_else(|_| "/var/lib/tyrosecd".into());
            let flag = tyrosd_core::safemode::flag_path(&dd);
            match action.as_str() {
                "on" => {
                    std::fs::write(&flag, b"switched on locally\n").with_context(|| flag.clone())?;
                    log("Safe mode ON – the agent switches off every active rule within 5 seconds and keeps them off until `tyrosecd safe-mode off`");
                }
                "off" => {
                    match std::fs::remove_file(&flag) {
                        Ok(()) => log("Safe mode switched off locally – rules apply again as soon as the central server answers"),
                        Err(_) => log("Safe mode was not switched on locally"),
                    }
                }
                "status" => {
                    let local = std::path::Path::new(&flag).exists();
                    log(format!("Local switch: {}", if local { "ON" } else { "off" }));
                    if let Ok(t) = std::fs::read_to_string(format!("{dd}/safe-mode.log")) {
                        for l in t.lines().rev().take(5).collect::<Vec<_>>().into_iter().rev() {
                            log(format!("  {l}"));
                        }
                    }
                }
                other => bail!("unknown: {other} (on | off | status)"),
            }
            Ok(())
        }
        Cmd::Actions { action, config } => {
            let mut cfg = AgentConfig::load(&config)?;
            let pick = |k: Vec<String>| -> Result<Vec<String>> {
                let k = if k.is_empty() { actions::DEFAULT_KINDS.iter().map(|s| s.to_string()).collect() } else { k };
                if let Some(bad) = k.iter().find(|x| !actions::KINDS.contains(&x.as_str())) {
                    bail!("unknown action {bad} (allowed: {})", actions::KINDS.join(", "));
                }
                Ok(k)
            };
            // Write permission (systemd drop-in) matching the enabled actions; webroots detected as in the check
            let dropin = |cfg: &AgentConfig, restart: bool| -> Result<()> {
                if !std::path::Path::new("/run/systemd/system").is_dir() {
                    return Ok(());
                }
                // detected webroots (also from the web server configuration); in system areas
                // (e.g. /usr/share/nginx/html) they remain blocked
                let mut paths: Vec<String> = decoy::webroots();
                paths.extend(cfg.action_paths.iter().cloned());
                let msg = actions::write_dropin(actions::DROPIN, &cfg.actions, &paths, restart).map_err(|e| anyhow::anyhow!(e))?;
                log(msg);
                Ok(())
            };
            match action {
                ActionsCmd::Enable { kinds, paths } => {
                    for k in pick(kinds)? {
                        if !cfg.actions.contains(&k) {
                            cfg.actions.push(k);
                        }
                    }
                    for p in paths {
                        let p = p.trim_end_matches('/').to_string();
                        if !cfg.action_paths.contains(&p) {
                            cfg.action_paths.push(p);
                        }
                    }
                    // validate first (invalid folders), then save
                    actions::dropin_content(&cfg.actions, &cfg.action_paths).map_err(|e| anyhow::anyhow!(e))?;
                    cfg.save(&config)?;
                    dropin(&cfg, true)?;
                }
                ActionsCmd::Disable { kinds } => {
                    // "disable" without a list switches off everything, including hardening
                    let k = if kinds.is_empty() { actions::KINDS.iter().map(|s| s.to_string()).collect() } else { pick(kinds)? };
                    cfg.actions.retain(|a| !k.contains(a));
                    cfg.save(&config)?;
                    // lift what is still active of the switched-off kinds (test report F14: blocks, isolation and holds
                    // used to stay – and without the key the control center could not lift an isolation any more)
                    let dd = cfg.data_dir.clone();
                    if k.iter().any(|x| x == "block_ip") {
                        let n = actions::lift_blocks(&dd);
                        if n > 0 {
                            log(format!("{n} IP block(s) lifted"));
                        }
                    }
                    if k.iter().any(|x| x == "isolate") && std::path::Path::new(&format!("{dd}/isolation.json")).exists() {
                        let _ = isolate::unisolate(&dd);
                        log("Isolation lifted");
                    }
                    if k.iter().any(|x| x == "procs") {
                        procs::on_safe_mode(&dd, true); // continues every held process
                    }
                    dropin(&cfg, true)?;
                }
                ActionsCmd::Status => {}
                ActionsCmd::Refresh => dropin(&cfg, false)?,
            }
            // 0.9.15: classic iptables needs its kernel table module, which the service may not load itself
            // (real-world case 08.12.2026: every block failed) – load it here, locally as root, only for block_ip
            if cfg.actions.iter().any(|a| a == "block_ip") {
                if let Some(m) = actions::load_block_modules() {
                    log(m);
                }
            }
            log(format!(
                "Actions from the central server: {}",
                if cfg.actions.is_empty() { "none (off)".to_string() } else { cfg.actions.join(", ") }
            ));
            Ok(())
        }
        Cmd::Deploy { action, config } => {
            let m = deploy_marker(&config);
            match action {
                DeployCmd::Start { label, minutes, paths } => {
                    tyrosd_core::deploy::DeployWindow::start(&m, &label, minutes, paths)?;
                    log(format!("Deploy window “{label}” active (max. {minutes} min)"));
                }
                DeployCmd::End => {
                    tyrosd_core::deploy::DeployWindow::end(&m)?;
                    log("Deploy window ended");
                }
            }
            Ok(())
        }
    }
}

/// At most this many access logs can be added by hand
const MAX_MANUAL_LOGS: usize = 50;

/// `tyrosecd weblog …` (0.9.14): access logs added by hand are stored in the agent configuration (root only, like
/// `actions enable`); the running agent reads the list again every 30 s – no restart needed
fn weblog_cli(action: WeblogCmd, config: &str) -> Result<()> {
    let mut cfg = AgentConfig::load(config)?;
    match action {
        WeblogCmd::Add { paths } => {
            if paths.is_empty() {
                bail!("give the path of the access log, e.g. tyrosecd weblog add /opt/apache/logs/access_log");
            }
            for p in &paths {
                let p = p.trim_end_matches('/');
                let (parsed, seen) = tyrosd_source_weblog::probe_log(p).map_err(|e| anyhow::anyhow!("{p}: {e}"))?;
                if seen == 0 {
                    log(format!("{p}: empty so far – it is read from now on"));
                } else if parsed == 0 {
                    log(format!("Note: none of the last {seen} lines of {p} is in combined or common log format – the agent only understands these formats (with or without a leading vhost:port)"));
                } else {
                    log(format!("{p}: {parsed} of the last {seen} lines readable"));
                }
                if !cfg.weblogs.iter().any(|x| x == p) {
                    if cfg.weblogs.len() >= MAX_MANUAL_LOGS {
                        bail!("at most {MAX_MANUAL_LOGS} access logs can be added by hand");
                    }
                    cfg.weblogs.push(p.to_string());
                }
            }
            cfg.save(config)?;
            log("Saved – the running agent reads the log(s) within 30 seconds (no restart needed). Undo: tyrosecd weblog remove PATH");
        }
        WeblogCmd::Remove { paths } => {
            let before = cfg.weblogs.len();
            cfg.weblogs.retain(|x| !paths.iter().any(|p| p.trim_end_matches('/') == x));
            if cfg.weblogs.len() == before {
                log("None of these paths was added by hand (logs found automatically cannot be removed here)");
            } else {
                cfg.save(config)?;
                log(format!("{} log(s) removed – the agent stops reading them within 30 seconds", before - cfg.weblogs.len()));
            }
        }
        WeblogCmd::List => {}
    }
    let found = tyrosd_source_weblog::servers::scan("/proc");
    let (logs, servers) = tyrosd_source_weblog::discover_all(&cfg.weblogs, &found);
    println!("Added by hand ({}):", cfg.weblogs.len());
    for p in &cfg.weblogs {
        println!("  {p}{}", if logs.contains(p) { "" } else { "  (does not exist or not readable – read as soon as it exists)" });
    }
    println!("Web servers seen ({}):", servers.len());
    for s in &servers {
        println!("  {} {} – {} access log(s){}", s.name, s.exe, s.logs.len(), if s.piped { ", some logs go to a program or syslog (not readable as a file)" } else { "" });
    }
    println!("Access logs read ({}):", logs.len());
    for p in &logs {
        println!("  {p}");
    }
    if logs.is_empty() && !servers.is_empty() {
        println!("\nNo access log found – web attacks are not detected on this server. Add the log file of the web server:\n  sudo /usr/local/bin/tyrosecd weblog add /path/to/access_log");
    }
    Ok(())
}

/// Remembers newly created PHP files in web directories (not during deploys/package updates).
struct RecentPhpSink(Arc<tyrosd_source_weblog::RecentPhp>);

impl Sink for RecentPhpSink {
    fn emit(&self, e: &tyrosd_core::Event) {
        if !matches!(e.op, tyrosd_core::Op::Create | tyrosd_core::Op::Rename) {
            return;
        }
        let note = e.note.as_deref().unwrap_or("");
        if note.split(',').any(|n| n == "pkg" || n.starts_with("deploy:")) {
            return;
        }
        self.0.note(&e.path, e.comm.as_deref().unwrap_or(""));
    }
}

/// 0.9.8: file-based detections on the finished events (history emptied, logging configuration, Python startup hooks,
/// systemd user units) – see `tyrosd_detect::filerules`. Reports only.
struct FileRuleSink {
    rules: tyrosd_detect::filerules::FileRules,
    spool: Arc<Spool>,
}

impl Sink for FileRuleSink {
    fn emit(&self, e: &tyrosd_core::Event) {
        if let Some(d) = self.rules.check(e) {
            let _ = self.spool.push(tyrosd_core::now_ns(), pb::envelope::Body::Detection(d));
        }
    }
}

/// N3 (plan 2026-11-30): ransomware patterns from file events (rename with an appended extension, ransom notes,
/// text files overwritten with random data). Reports only; holding the process is an optional central measure.
struct RansomSink {
    det: std::sync::Mutex<tyrosd_detect::ransom::Detector>,
    /// cheap pre-filter for signal 3: text-like files modified per process key in the current minute – the file head
    /// is only read once a process modified many of them
    mods: std::sync::Mutex<std::collections::HashMap<String, (u64, usize, usize)>>,
    /// 0.9.15 (RB-1): exemption decided by program file per (pid, program) – a file check per process, not per event
    exempt: std::sync::Mutex<std::collections::HashMap<(i32, String), bool>>,
    spool: Arc<Spool>,
}

impl RansomSink {
    fn new(spool: Arc<Spool>) -> RansomSink {
        RansomSink { det: Default::default(), mods: Default::default(), exempt: Default::default(), spool }
    }

    /// The writing program is exempt (`ransom::exempt`): program file, for interpreters the script from the command line
    /// recorded at the start
    fn exempt(&self, pid: i32, exe: &str) -> bool {
        if exe.is_empty() {
            return false;
        }
        let key = (pid, exe.to_string());
        if let Some(v) = self.exempt.lock().unwrap().get(&key) {
            return *v;
        }
        let cmdline = tyrosd_core::proctable::get(pid, None)
            .filter(|e| e.exe == exe)
            .map(|e| e.cmdline)
            .or_else(|| std::fs::read(format!("/proc/{pid}/cmdline")).ok().map(|c| String::from_utf8_lossy(&c).replace('\0', " ")))
            .unwrap_or_default();
        let v = tyrosd_detect::ransom::exempt(exe, &cmdline);
        let mut m = self.exempt.lock().unwrap();
        if m.len() >= 4096 {
            m.clear();
        }
        m.insert(key, v);
        v
    }
}

impl Sink for RansomSink {
    fn emit(&self, e: &tyrosd_core::Event) {
        use tyrosd_detect::ransom;
        if !matches!(e.op, tyrosd_core::Op::Create | tyrosd_core::Op::Modify | tyrosd_core::Op::Rename | tyrosd_core::Op::Delete) {
            return;
        }
        let note = e.note.as_deref().unwrap_or("");
        let comm = e.comm.as_deref().unwrap_or("");
        let exe = e.exe.as_deref().unwrap_or("");
        if note.split(',').any(|n| n == "pkg") {
            return;
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let key = ransom::proc_key(e.pid.unwrap_or(0), comm, &e.proc_chain);
        // 0.9.15 (V4-06, T1490): backups deleted – also by the exempt programs (rsync --delete, restic, borg): only a
        // scheduled job (cron, systemd timer) rotates backups; checked once the threshold is reached
        // A2-4: rsync's temporary files (`.name.Ab12Cd`) removed by a transfer are no deleted backups
        if e.op == tyrosd_core::Op::Delete && !tyrosd_detect::ransom::rsync_temp_delete(&e.path, comm, &e.proc_chain) {
            let found = self.det.lock().unwrap().backup_delete(&key, now, &e.path);
            if let Some(f) = found {
                let pid = e.pid.unwrap_or(0).max(0) as u32;
                if !tyrosd_detect::behavior::scheduled_job(pid, &tyrosd_detect::proc::trusted_chain(pid, 12)) {
                    let who = if comm.is_empty() { "unknown process".to_string() } else { comm.to_string() };
                    let _ = self.spool.push(
                        tyrosd_core::now_ns(),
                        pb::envelope::Body::Detection(pb::Detection {
                            rule: "backup_deleted".into(),
                            severity: "high".into(),
                            title: format!("Backups deleted: {who} ({})", f.detail),
                            detail: format!(
                                "Not started by cron or a systemd timer – attackers delete backups before encrypting or wiping (T1490).\nExamples:\n{}",
                                f.examples.join("\n")
                            ),
                            pid,
                            exe: exe.to_string(),
                            proc_chain: e.proc_chain.clone(),
                            key: format!("backup_deleted|{key}"),
                        }),
                    );
                }
            }
        }
        if self.exempt(e.pid.unwrap_or(0), exe) {
            return;
        }
        let found = match e.op {
            tyrosd_core::Op::Rename => e.old_path.as_deref().and_then(|old| self.det.lock().unwrap().rename(&key, now, old, &e.path)),
            tyrosd_core::Op::Create => self.det.lock().unwrap().create(&key, now, &e.path),
            tyrosd_core::Op::Delete => self.det.lock().unwrap().delete(&key, now, &e.path, !comm.is_empty()),
            _ => {
                if !ransom::textlike(&e.path) {
                    return;
                }
                let hot = {
                    let mut m = self.mods.lock().unwrap();
                    if m.len() > 512 {
                        m.retain(|_, v| now.saturating_sub(v.0) < ransom::WINDOW_S);
                    }
                    let v = m.entry(key.clone()).or_insert((now, 0, 0));
                    if now.saturating_sub(v.0) >= ransom::WINDOW_S {
                        *v = (now, 0, 0);
                    }
                    v.1 += 1;
                    // read the file head only once a program rewrote many text files, and at most 200 times a minute
                    // (cache folders rewrite thousands of PHP files; 50 random-looking ones are enough for the alarm)
                    let read = v.1 >= 20 && v.2 < 200;
                    if read {
                        v.2 += 1;
                    }
                    read
                };
                if !hot {
                    return;
                }
                let mut head = vec![0u8; 4096];
                let n = std::fs::File::open(&e.path).and_then(|mut f| std::io::Read::read(&mut f, &mut head)).unwrap_or(0);
                head.truncate(n);
                self.det.lock().unwrap().overwrite(&key, now, &e.path, &head)
            }
        };
        let Some(f) = found else { return };
        let who = if comm.is_empty() { "unknown process".to_string() } else { comm.to_string() };
        let _ = self.spool.push(
            tyrosd_core::now_ns(),
            pb::envelope::Body::Detection(pb::Detection {
                rule: "ransomware".into(),
                severity: "critical".into(),
                title: format!("Possible ransomware: {who} ({})", f.detail),
                detail: format!("Signal: {}
Examples:
{}", f.signal, f.examples.join("
")),
                pid: e.pid.unwrap_or(0).max(0) as u32,
                exe: exe.to_string(),
                proc_chain: e.proc_chain.clone(),
                key: format!("ransomware|{key}|{}", f.signal),
            }),
        );
    }
}

/// Real-time malware check (security plan, item 5): every new/changed PHP/JS file in web directories
/// is checked against the patterns of the compromise check. Own thread with a bounded queue, so that
/// large deploys do not slow down monitoring. If the queue is full, nothing is silently dropped
/// (security review: "webshell scan drops under load"): losses are counted, their folders queued and
/// re-checked as soon as the queue is empty.
/// (path, writer comm, chain, deploy window, pid, writer exe, cache folder – V4-01: strong patterns only, no folder re-scan)
type WebshellJob = (String, String, Vec<String>, bool, i32, String, bool);

#[derive(Default)]
struct WebshellDrops {
    count: std::sync::atomic::AtomicU64,
    dirs: std::sync::Mutex<std::collections::HashSet<String>>,
}

struct WebshellSink(std::sync::mpsc::SyncSender<WebshellJob>, Arc<WebshellDrops>);

/// queue at most this many folders for the re-scan (beyond that: periodic reconciliation + check)
const WEBSHELL_RESCAN_DIRS: usize = 2000;
/// at most this many files per re-checked folder
const WEBSHELL_RESCAN_FILES: usize = 5000;

fn web_dir(path: &str) -> bool {
    // in containers the path inside the container counts (/var/lib/machines/app/var/www/… → /var/www/…)
    let l = tyrosd_core::container::effective(path).to_ascii_lowercase();
    l.starts_with("/var/www/") || l.starts_with("/srv/") || l.contains("/public_html/") || l.contains("/httpdocs/") || l.starts_with("/usr/share/nginx/")
}

fn web_code(path: &str) -> bool {
    let l = path.to_ascii_lowercase();
    web_dir(path) && [".php", ".phtml", ".phar", ".php5", ".php7", ".pht", ".inc", ".js"].iter().any(|e| l.ends_with(e)) && !l.contains("/node_modules/")
}

/// EICAR test file (any extension): the 68-character test string at the start, at most 128 bytes in total, only
/// whitespace after it – the standard definition. Comparison run 05.12.2026: as .txt in the uploads it went unnoticed.
fn eicar_file(path: &str) -> bool {
    // assembled at runtime so that the agent binary itself does not contain the test string
    let s = format!("{}{}", r"X5O!P%@AP[4\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
    let Ok(m) = std::fs::symlink_metadata(path) else { return false };
    if !m.is_file() || m.len() < s.len() as u64 || m.len() > EICAR_MAX {
        return false;
    }
    let Ok(b) = std::fs::read(path) else { return false };
    b.starts_with(s.as_bytes()) && b[s.len()..].iter().all(|c| c.is_ascii_whitespace())
}
const EICAR_MAX: u64 = 128;

impl Sink for WebshellSink {
    fn emit(&self, e: &tyrosd_core::Event) {
        if !matches!(e.op, tyrosd_core::Op::Create | tyrosd_core::Op::Modify | tyrosd_core::Op::Rename) {
            return;
        }
        // other files in the webroots only if small enough for the EICAR test file (one stat per write)
        if !(web_code(&e.path) || yara_rules::tmp_file(&e.path)
            || (web_dir(&e.path) && std::fs::symlink_metadata(&e.path).is_ok_and(|m| m.is_file() && m.len() <= EICAR_MAX)))
        {
            return;
        }
        let note = e.note.as_deref().unwrap_or("");
        if note.split(',').any(|n| n == "pkg") {
            return;
        }
        let deploy = note.split(',').any(|n| n.starts_with("deploy:"));
        let job = (e.path.clone(), e.comm.clone().unwrap_or_default(), e.proc_chain.clone(), deploy, e.pid.unwrap_or(0), e.exe.clone().unwrap_or_default(), false);
        if let Err(std::sync::mpsc::TrySendError::Full(job)) = self.0.try_send(job) {
            self.1.count.fetch_add(1, Ordering::Relaxed);
            if let Some((dir, _)) = job.0.rsplit_once('/') {
                let mut d = self.1.dirs.lock().unwrap();
                if d.len() < WEBSHELL_RESCAN_DIRS {
                    d.insert(dir.to_string());
                }
            }
        }
    }
}

/// V4-01 (0.9.15): PHP written into an ignored application cache folder (`Processor::cache_code`, never transmitted).
/// Two checks, reported only on a finding:
/// 1. a foreign program in web context wrote it (`tyrosd_detect::foreign_cache_writer`: a shell or download tool as the
///    web server account or under the web server – the application itself writes its cache through PHP);
/// 2. the content: web-shell patterns (strong ones only) and YARA (high/critical only) in the webshell worker.
///
/// Caches are rebuilt in bursts (Symfony/Shopware warm-up: thousands of files): at most `CACHE_SCAN_PER_MIN` files a
/// minute go to the content check, the rest is counted, never queued for a folder re-scan.
struct CacheCodeSink {
    tx: std::sync::mpsc::SyncSender<WebshellJob>,
    spool: Arc<Spool>,
    /// (minute, files queued in it, skipped in total)
    budget: std::sync::Mutex<(u64, u32, u64)>,
    /// writer report per (program, folder) at most once an hour
    reported: std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
}

const CACHE_SCAN_PER_MIN: u32 = 300;

impl Sink for CacheCodeSink {
    fn emit(&self, e: &tyrosd_core::Event) {
        if e.note.as_deref().unwrap_or("").split(',').any(|n| n == "pkg") {
            return;
        }
        let exe = e.exe.clone().unwrap_or_default();
        let pid = e.pid.unwrap_or(0);
        let web_account = if pid > 0 { tyrosd_detect::web_account_of(pid) } else { None };
        if let Some(sev) = tyrosd_detect::foreign_cache_writer(&exe, &e.proc_chain, web_account.is_some()) {
            let dir = e.path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            let key = format!("cache_code_written|{exe}|{dir}");
            let fresh = {
                let mut r = self.reported.lock().unwrap();
                if r.len() > 2000 {
                    r.retain(|_, t| t.elapsed() < Duration::from_secs(3600));
                }
                let fresh = !r.get(&key).is_some_and(|t| t.elapsed() < Duration::from_secs(3600));
                if fresh {
                    r.insert(key.clone(), std::time::Instant::now());
                }
                fresh
            };
            if fresh {
                let comm = e.comm.clone().unwrap_or_default();
                let who = web_account.map(|a| format!(" as {a}")).unwrap_or_default();
                let _ = self.spool.push(
                    tyrosd_core::now_ns(),
                    pb::envelope::Body::Detection(pb::Detection {
                        rule: "cache_code_written".into(),
                        severity: sev.into(),
                        title: format!("PHP code placed in a cache folder by {comm}: {}", e.path.rsplit('/').next().unwrap_or(&e.path)),
                        detail: format!(
                            "{}\nWritten by: {comm} ({exe}){who}\nApplications write their cache through PHP itself; another program in web context placing PHP code in a cache folder is how web shells hide a backdoor that is loaded on every request",
                            e.path
                        ),
                        pid: pid.max(0) as u32,
                        exe: exe.clone(),
                        proc_chain: e.proc_chain.clone(),
                        key,
                    }),
                );
            }
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() / 60).unwrap_or(0);
        {
            let mut b = self.budget.lock().unwrap();
            if b.0 != now {
                if b.2 > 0 {
                    log(format!("Cache folders: {} PHP writes not content-checked (more than {CACHE_SCAN_PER_MIN} a minute or queue full)", b.2));
                    b.2 = 0;
                }
                *b = (now, 0, b.2);
            }
            if b.1 >= CACHE_SCAN_PER_MIN {
                b.2 += 1;
                return;
            }
            b.1 += 1;
        }
        let job = (e.path.clone(), e.comm.clone().unwrap_or_default(), e.proc_chain.clone(), false, pid, exe, true);
        if self.tx.try_send(job).is_err() {
            self.budget.lock().unwrap().2 += 1;
        }
    }
}

fn webshell_worker(spool: Arc<Spool>) -> WebshellSink {
    let (tx, rx) = std::sync::mpsc::sync_channel::<WebshellJob>(2000);
    let drops = Arc::new(WebshellDrops::default());
    let drops2 = drops.clone();
    std::thread::Builder::new()
        .name("webshell-scan".into())
        .spawn(move || {
            let mut recent: std::collections::HashMap<String, std::time::Instant> = Default::default();
            // YARA: scan the same file at most once per minute (temp files are often written in many steps)
            let mut yara_seen: std::collections::HashMap<String, std::time::Instant> = Default::default();
            let mut check = |(path, comm, chain, deploy, pid, exe, cache): WebshellJob| {
                if eicar_file(&path) {
                    let key = format!("yara|{path}|EICAR_Test_File");
                    if !recent.get(&key).is_some_and(|t| t.elapsed() < Duration::from_secs(3600)) {
                        recent.insert(key.clone(), std::time::Instant::now());
                        let by = if comm.is_empty() { String::new() } else { format!("\nWritten by: {comm}") };
                        let _ = spool.push(
                            tyrosd_core::now_ns(),
                            pb::envelope::Body::Detection(pb::Detection {
                                rule: "yara".into(),
                                severity: "high".into(),
                                title: format!("Malware signature in file: {} (EICAR test file)", path.rsplit('/').next().unwrap_or(&path)),
                                detail: format!("{path}\nSignature: EICAR anti-virus test file (harmless test pattern, used to check malware detection){by}"),
                                pid: pid.max(0) as u32,
                                exe: exe.clone(),
                                proc_chain: chain.clone(),
                                key,
                            }),
                        );
                    }
                    return;
                }
                // small non-code files of the webroots were only queued for the EICAR check
                if !web_code(&path) && !yara_rules::tmp_file(&path) && !cache {
                    return;
                }
                if !yara_seen.get(&path).is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
                    if yara_seen.len() > 20_000 {
                        yara_seen.retain(|_, t| t.elapsed() < Duration::from_secs(60));
                    }
                    yara_seen.insert(path.clone(), std::time::Instant::now());
                    let limit = if web_code(&path) || cache { yara_rules::MAX_WEB } else { yara_rules::MAX_OTHER };
                    // 0.9.12: the YARA engine parses foreign files (pe/elf modules) – a panic there skips only this file
                    let fs = tyrosd_core::guard::isolated("YARA scan of a file", || yara_rules::scan_path_ex(&path, limit)).unwrap_or_default();
                    let yh = fs.hits;
                    // known malware by SHA-256 (list from the signed rule package; the hash of the data read for the scan)
                    if let Some(h) = &fs.hash {
                        let key = format!("malware_hash|{path}|{}", h.sha256);
                        if !recent.get(&key).is_some_and(|t| t.elapsed() < Duration::from_secs(3600)) {
                            recent.insert(key.clone(), std::time::Instant::now());
                            let by = if comm.is_empty() { String::new() } else { format!("
Written by: {comm}") };
                            let _ = spool.push(
                                tyrosd_core::now_ns(),
                                pb::envelope::Body::Detection(pb::Detection {
                                    rule: "malware_hash".into(),
                                    severity: if deploy { "medium" } else { "critical" }.into(),
                                    title: format!("Known malware (hash): {}", path.rsplit('/').next().unwrap_or(&path)),
                                    detail: format!("{}{by}", tyrosd_yara::hash_detail(&path, h)),
                                    pid: pid.max(0) as u32,
                                    exe: exe.clone(),
                                    proc_chain: chain.clone(),
                                    key,
                                }),
                            );
                        }
                    }
                    // cache folders (V4-01): only high/critical signatures (generated code, no weak hints)
                    if !yh.is_empty() && !(cache && tyrosd_yara::severity(&yh) == "medium") {
                        let key = format!("yara|{path}|{}", yh.iter().map(|h| h.rule.as_str()).collect::<Vec<_>>().join(","));
                        if !recent.get(&key).is_some_and(|t| t.elapsed() < Duration::from_secs(3600)) {
                            recent.insert(key.clone(), std::time::Instant::now());
                            let by = if comm.is_empty() { String::new() } else { format!("\nWritten by: {comm}") };
                            let sev = if deploy { "medium" } else { tyrosd_yara::severity(&yh) };
                            let _ = spool.push(
                                tyrosd_core::now_ns(),
                                pb::envelope::Body::Detection(pb::Detection {
                                    rule: "yara".into(),
                                    severity: sev.into(),
                                    title: format!("Malware signature in file: {} ({})", path.rsplit('/').next().unwrap_or(&path), yh[0].rule),
                                    detail: format!("{}{by}{}", tyrosd_yara::detail(&path, &yh), if deploy { "\n(written during a deploy window)" } else { "" }),
                                    pid: pid.max(0) as u32,
                                    exe: exe.clone(),
                                    proc_chain: chain.clone(),
                                    key,
                                }),
                            );
                        }
                    }
                }
                // outside the webroots (temp folders): dependency trees and build output of projects copied to /tmp are no
                // dropped web shells (data check 29.11.2026: 13 of 13 hits were Next.js files in /tmp/…/node_modules and
                // own scripts); YARA above still checks them
                let web = web_code(&path) || cache;
                let l = path.to_ascii_lowercase();
                if !web && ["/node_modules/", "/vendor/", "/.next/", "/dist/", "/build/"].iter().any(|d| l.contains(d)) {
                    return;
                }
                let hits = tyrosd_core::guard::isolated("web-shell check of a file", || tyrosd_check::web::scan_file(&path)).unwrap_or_default();
                // cache folders (V4-01): generated code – only strong patterns count, weak pairs are noise there
                if hits.is_empty() || (cache && !tyrosd_check::web::any_strong(&hits)) {
                    return;
                }
                let key = format!("{path}|{}", hits.join(","));
                if recent.get(&key).is_some_and(|t| t.elapsed() < Duration::from_secs(3600)) {
                    return;
                }
                if recent.len() > 5000 {
                    recent.clear();
                }
                recent.insert(key.clone(), std::time::Instant::now());
                let by = if comm.is_empty() { String::new() } else { format!("\nWritten by: {comm}") };
                let _ = spool.push(
                    tyrosd_core::now_ns(),
                    pb::envelope::Body::Detection(pb::Detection {
                        rule: "webshell_written".into(),
                        // critical only where the web server can run it; a file in /tmp is staging at most → high
                        severity: if deploy || !web { "high" } else { "critical" }.into(),
                        title: format!(
                            "Malicious code detected in file: {}{}",
                            path.rsplit('/').next().unwrap_or(&path),
                            tyrosd_core::container::container_path(&path).map(|c| format!(" [Container {}]", c.label)).unwrap_or_default()
                        ),
                        detail: format!(
                            "{path}\nPattern: {}{by}{}{}",
                            hits.join(", "),
                            if deploy { "\n(written during a deploy window)" } else { "" },
                            if cache { "\nIn an application cache folder: the application loads this code on every request; a backdoor there survives a cleanup of the code folders" } else { "" }
                        ),
                        pid: pid.max(0) as u32,
                        exe,
                        proc_chain: chain,
                        key,
                    }),
                );
            };
            loop {
                match rx.recv_timeout(Duration::from_secs(2)) {
                    Ok(job) => check(job),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        // Queue empty: re-check skipped folders
                        let dirs: Vec<String> = std::mem::take(&mut *drops2.dirs.lock().unwrap()).into_iter().collect();
                        if dirs.is_empty() {
                            continue;
                        }
                        let lost = drops2.count.swap(0, Ordering::Relaxed);
                        log(format!("Malware check: {lost} files skipped under load – re-checking {} folders", dirs.len()));
                        for d in dirs {
                            let Ok(rd) = std::fs::read_dir(&d) else { continue };
                            for e in rd.flatten().take(WEBSHELL_RESCAN_FILES) {
                                let p = e.path().to_string_lossy().into_owned();
                                if e.file_type().is_ok_and(|t| t.is_file()) && web_code(&p) {
                                    check((p, String::new(), Vec::new(), false, 0, String::new(), false));
                                }
                            }
                        }
                    }
                    Err(_) => return,
                }
            }
        })
        .ok();
    WebshellSink(tx, drops)
}

/// Open the self-update window for the folder of the running program (see `tyrosd_core::procinfo::note_self_update`)
fn note_self_update(applying: bool) {
    let exe = std::env::current_exe().ok().map(|p| p.to_string_lossy().trim_end_matches(" (deleted)").to_string()).unwrap_or_default();
    if let Some((dir, _)) = exe.rsplit_once('/').filter(|(d, _)| !d.is_empty()) {
        tyrosd_core::procinfo::note_self_update(dir, applying);
    }
}

/// Remove leftovers of the self-update of early versions (`/tmp/tyrosd-new`, reported by the check as
/// "ELF program in /tmp") – only exactly these names, only regular root-owned ELF files, older than
/// one day (an update currently in progress is never affected).
fn cleanup_stale_update_files() {
    use std::os::unix::fs::MetadataExt;
    for p in ["/tmp/tyrosd-new", "/tmp/tyrosecd-new", "/var/tmp/tyrosd-new", "/var/tmp/tyrosecd-new"] {
        let Ok(m) = std::fs::symlink_metadata(p) else { continue };
        let old = m.modified().ok().and_then(|t| t.elapsed().ok()).is_some_and(|d| d > Duration::from_secs(86_400));
        let mut head = [0u8; 4];
        let elf = std::fs::File::open(p).and_then(|mut f| std::io::Read::read_exact(&mut f, &mut head)).is_ok() && &head == b"\x7fELF";
        if m.is_file() && m.uid() == 0 && old && elf && std::fs::remove_file(p).is_ok() {
            log(format!("old update file {p} removed"));
        }
    }
}

/// Switch the former default address of the central server to `SERVER_DEFAULT` if it is reachable (TLS with
/// server CA, hostname and client certificate). Saves the configuration; true = switched.
fn migrate_server(config: &str, cfg: &mut AgentConfig) -> bool {
    use tyrosd_transport::config::{legacy_server, SERVER_DEFAULT};
    if !legacy_server(&cfg.server) {
        return false;
    }
    match tyrosd_transport::client::probe(cfg, SERVER_DEFAULT) {
        Ok(()) => {
            let old = std::mem::replace(&mut cfg.server, SERVER_DEFAULT.to_string());
            match cfg.save(config) {
                Ok(()) => log(format!("Central server switched: {old} → {SERVER_DEFAULT}")),
                Err(e) => log(format!("Central server {SERVER_DEFAULT} reachable, but the configuration cannot be saved ({e:#}) – applies to this run only")),
            }
            true
        }
        Err(e) => {
            log(format!("Central server stays {} – new address not reachable yet ({e:#})", cfg.server));
            false
        }
    }
}

/// Agent service connected to the central server.
fn run_agent(config: &str) -> Result<()> {
    let mut cfg = AgentConfig::load(config)?;
    if !cfg.enrolled() {
        bail!("not enrolled – first run: tyrosecd enroll --server … --token …");
    }
    // 0.9.12: panics in parsers of untrusted data drop only that item; any other panic ends the agent as before, after
    // writing its last words (reported at the next start)
    let last_words = format!("{}/last_words", cfg.data_dir);
    tyrosd_core::guard::install_hook(Some(last_words.clone()));
    cleanup_stale_update_files();
    // former default address (app.tyrosec.com:8443) → ingest.tyrosec.com (port 443): only if the new address
    // is reachable; otherwise everything stays as before and a background attempt switches the configuration later
    if !migrate_server(config, &mut cfg) && tyrosd_transport::config::legacy_server(&cfg.server) {
        let (path, c) = (config.to_string(), cfg.clone());
        std::thread::Builder::new().name("server-migrate".into()).spawn(move || {
            let mut c = c;
            loop {
                std::thread::sleep(Duration::from_secs(6 * 3600));
                if migrate_server(&path, &mut c) {
                    log("new address applies from the next agent restart");
                    break;
                }
            }
        })?;
    }
    // Revert to the old version if an update repeatedly fails to start stably
    // (only without systemd; under systemd the unit's ExecStartPre handles this)
    if std::env::var_os("INVOCATION_ID").is_none() {
        if let Some(msg) = update::startup_check(&cfg.data_dir) {
            log(msg);
            std::process::exit(75);
        }
    }
    // 0.9.13: started after an own update (marker not yet confirmed) – the scan reports the agent's new program files;
    // they are the agent's own (see tyrosd_core::procinfo::own_update_writer)
    if std::path::Path::new(&format!("{}/update.json", cfg.data_dir)).is_file() {
        note_self_update(false);
    }
    // 0.9.18 (stress test F1): the data files are opened with self-healing. A damaged file is moved aside and rebuilt; if the
    // data directory cannot be used at all (read-only, full), the agent waits with a growing pause (10 s … 5 min) inside this
    // process – no restart storm – and starts by itself as soon as it works. SIGTERM ends the wait.
    install_signal_handler();
    let state_path = cfg.state_path();
    // 0.9.18 (F3): the stored diff bases (`cache_mb`, default 500 MB) never take more than a tenth of the space that is free on
    // the data partition (our own state file counts as free), but at least 32 MB – a small disk must not be filled by the agent.
    let mut cache_bytes = cfg.cache_mb * 1024 * 1024;
    if let Some(free) = tyrosd_core::heal::free_bytes(std::path::Path::new(&cfg.data_dir)) {
        let own = std::fs::metadata(&state_path).map(|m| m.len()).unwrap_or(0);
        let limit = (free.saturating_add(own) / 10).max(32 << 20);
        if limit < cache_bytes {
            log(format!("diff-base budget reduced from {} MB to {} MB (a tenth of the free space on the data partition)", cache_bytes >> 20, limit >> 20));
            cache_bytes = limit;
        }
    }
    // waiting that ends with an error caused by the environment is no failed start of a self-update (review N6)
    let gave_up = |e: anyhow::Error| {
        if tyrosd_core::heal::is_environment(&e) {
            if update::forgive_wait(&cfg.data_dir) {
                log("waiting for the data directory ended: not counted as a failed start of the update (limited per update)");
            }
        } else if std::path::Path::new(&format!("{}/update.json", cfg.data_dir)).exists() {
            log("the data directory error is not an environment fault of the kind that is forgiven: this start counts for the update rollback");
        }
        e
    };
    // review N1: a durable note `<state>.healed` is written before a damaged state file is moved aside (see below)
    let Some((state, state_healed)) = tyrosd_core::heal::retry_open("state file", &STOP, || {
        tyrosd_core::heal::open_healing_hook(
            &state_path,
            "state file",
            |reason| tyrosd_core::heal::note_state_healing(&state_path, reason),
            || State::open(&state_path, 16, cache_bytes),
        )
    })
    .map_err(gave_up)?
    else {
        log("stopped while waiting for the data directory");
        return Ok(());
    };
    let state_healed = match state_healed {
        Some(h) => {
            tyrosd_core::heal::note_state_healed(&state_path, &h);
            Some(h)
        }
        // an earlier start healed the file and ended before the central server was told
        None => tyrosd_core::heal::read_healed_marker(&state_path),
    };
    let first_run = !state.is_complete();
    // Safe mode (plan "active defence"): central server silent for safe_after_min or local switch → every active rule off
    tyrosd_core::safemode::init(&cfg.data_dir, Duration::from_secs(cfg.safe_after_min.clamp(5, 60) * 60));
    let (spool_path, spool_soft, spool_hard) = (cfg.spool_path(), cfg.spool_mb * 1024 * 1024, cfg.spool_max_mb.max(1) * 1024 * 1024);
    let Some((spool, spool_healed)) = tyrosd_core::heal::retry_open("spool", &STOP, || Spool::open_healing(&spool_path, spool_soft, spool_hard))
        .map_err(gave_up)?
    else {
        log("stopped while waiting for the data directory");
        return Ok(());
    };
    let spool = Arc::new(spool);
    // review N1: tell the central server about a rebuilt state file NOW and make it durable – not after the monitoring is set
    // up (minutes on large servers; an end of the process before that would make the next start look like a first run). The
    // note on disk is removed only after the message is in the spool on disk; a failure is logged and tried again below.
    let mut state_healed_sent = false;
    if let Some(h) = &state_healed {
        match spool.push_state_healed(h) {
            Ok(()) => {
                tyrosd_core::heal::clear_healed_marker(&state_path);
                state_healed_sent = true;
            }
            Err(e) => log(format!("state_healed could not be queued yet ({e:#}); trying again after the start")),
        }
    }
    for h in [&state_healed, &spool_healed].into_iter().flatten() {
        log(format!("self-healing: {} was damaged ({} B) and has been rebuilt", h.what, h.size));
    }
    let _ = monitor::REPORT_SPOOL.set(spool.clone());
    // newly created PHP files (for the access-log analysis: "new file is being requested")
    let recent_php = Arc::new(tyrosd_source_weblog::RecentPhp::default());
    let recent_path = format!("{}/recent_php.json", cfg.data_dir);
    recent_php.load(&recent_path);
    let webshell = webshell_worker(spool.clone());
    let cache_code = CacheCodeSink { tx: webshell.0.clone(), spool: spool.clone(), budget: Default::default(), reported: Default::default() };
    let mut sinks: Vec<Box<dyn Sink>> = vec![
        Box::new(SpoolSink { spool: spool.clone() }),
        Box::new(RecentPhpSink(recent_php.clone())),
        Box::new(webshell),
        Box::new(FileRuleSink { rules: Default::default(), spool: spool.clone() }),
    ];
    if let Some(j) = &cfg.events_jsonl {
        sinks.push(Box::new(JsonlSink::open(Some(j))?));
    }
    let mut p = Processor::new(Arc::new(Policy::default_policy()), state.clone(), Box::new(MultiSink(sinks)), Algo::Sha256);
    // ransomware patterns see every event before the hot-directory throttle (lab run 30.11.2026)
    p.watch = Some(Box::new(RansomSink::new(spool.clone())));
    p.cache_code = Some(Box::new(cache_code));
    p.deploy = Some(tyrosd_core::deploy::DeployWindow::new(format!("{}/deploy.json", cfg.data_dir)));
    let proc = Arc::new(p);
    install_signal_handler();
    let scan_roots = if cfg.scan_roots.is_empty() { default_scan_roots() } else { cfg.scan_roots.clone() };
    // Sending and heartbeat before setting up monitoring: on large servers (137,000 folders, inotify) that takes
    // minutes – the server should still show up immediately as "reporting" (real-world case on one installation)
    let backend_shared = Arc::new(std::sync::RwLock::new("start".to_string()));
    let stop = Arc::new(AtomicBool::new(false));
    // Sending
    let snd = sender::Sender {
        client: Client::new(&cfg, true)?,
        spool: spool.clone(),
        state: state.clone(),
        stats: Default::default(),
    };
    let st = stop.clone();
    let sender_thread = std::thread::Builder::new().name("sender".into()).spawn(move || snd.run(st))?;
    // Heartbeat
    {
        let client = Client::new(&cfg, true)?;
        let (sp, st, be) = (spool.clone(), stop.clone(), backend_shared.clone());
        let (auto_update, fixed_base, data_dir) = (cfg.auto_update, cfg.update_base.clone(), cfg.data_dir.clone());
        let sources = cfg.update_sources.clone();
        let yara_on = cfg.yara;
        if yara_on {
            yara_rules::start(cfg.data_dir.clone());
        }
        // Beaconing sample: every 30 s record new outgoing connections per minute (incl. TIME_WAIT;
        // analysis in the central server)
        if cfg.beaconing {
            // Domain names of the targets from DNS responses (read only; without AF_PACKET/CAP_NET_RAW in the unit:
            // no names)
            let st_dns = stop.clone();
            let _ = std::thread::Builder::new().name("beacon-dns".into()).spawn(move || tyrosd_detect::dns::run(st_dns, |m: String| log(m)));
            let st = stop.clone();
            let _ = std::thread::Builder::new().name("beacon".into()).spawn(move || {
                let mut s = tyrosd_detect::beacon::Sampler::default();
                while !st.load(Ordering::Relaxed) {
                    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                    tyrosd_detect::beacon::sample(&mut s, now);
                    for _ in 0..tyrosd_detect::beacon::INTERVAL_S {
                        if st.load(Ordering::Relaxed) {
                            break;
                        }
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            });
        }
        // SSH approval (0.9.0): local socket for pam-check; requests go to the central server via the spool
        {
            let sp = spool.clone();
            if let Err(e) = sshapproval::serve(&cfg.data_dir, &cfg.host_id, move |a| {
                let _ = sp.push(tyrosd_core::now_ns(), pb::envelope::Body::SshApproval(a));
            }) {
                log(format!("SSH approval socket not available: {e:#}"));
            }
        }
        // Fast channel (0.8.0): the central server answers /v1/wait as soon as something is waiting → heartbeat now
        {
            let (wc, ws) = (Client::new(&cfg, true)?, stop.clone());
            std::thread::Builder::new().name("wait".into()).spawn(move || sender::wait_loop(wc, ws))?;
        }
        // Actions: restore blocks after a restart; permissions are re-read on every heartbeat
        // only while the key is still on (test report F14: a switched-off kind must not come back after a restart)
        if cfg.actions.iter().any(|a| a == "block_ip") {
            actions::maintain_blocks(&cfg.data_dir, true);
        } else {
            actions::lift_blocks(&cfg.data_dir);
        }
        // Safe mode: lift / restore the active rules on every change, report the change (delivered once the central
        // server is reachable again – the spool keeps it)
        {
            let dd = cfg.data_dir.clone();
            {
                let mut h = actions::SAFE_HOOKS.lock().unwrap_or_else(|e| e.into_inner());
                h.push(procs::on_safe_mode);
                h.push(isolate::on_safe_mode);
            }
            if cfg.actions.iter().any(|a| a == "isolate") {
                isolate::restore_after_start(&cfg.data_dir);
            } else {
                let _ = isolate::unisolate(&cfg.data_dir);
            }
            let sp_iso = spool.clone();
            isolate::start_watch(&cfg.data_dir, move |d| {
                let _ = sp_iso.push(tyrosd_core::now_ns(), pb::envelope::Body::Detection(d));
            });
            tyrosd_core::safemode::on_change(move |on| actions::on_safe_mode(&dd, on));
            let sp = spool.clone();
            tyrosd_core::safemode::watch(&STOP, move |on, why| {
                log(format!("Safe mode {} ({why})", if on { "ON – every active rule switched off" } else { "OFF – rules apply again" }));
                let d = pb::Detection {
                    rule: if on { "safe_mode_on" } else { "safe_mode_off" }.into(),
                    severity: if on { "high" } else { "info" }.into(),
                    title: if on { format!("Safe mode on: every active rule switched off ({why})") } else { format!("Safe mode off: rules apply again ({why})") },
                    detail: format!("{}\nLocal switch: sudo tyrosecd safe-mode on|off|status", if on { "Execution guard, held processes, isolation, IP blocks and SSH approval are off while safe mode is on." } else { "Execution guard, held processes, isolation, IP blocks and SSH approval are active again." }),
                    key: format!("safe_mode|{}", tyrosd_core::now_ns() / 1_000_000_000),
                    ..Default::default()
                };
                let _ = sp.push(tyrosd_core::now_ns(), pb::envelope::Body::Detection(d));
            });
        }
        let (cfg_path, act_spool, act_dir, act_state) = (config.to_string(), spool.clone(), cfg.data_dir.clone(), state.clone());
        let central = cfg.server.trim_start_matches("https://").split(['/', ':']).next().unwrap_or("").to_string();
        let cfg_path2 = cfg_path.clone();
        std::thread::Builder::new()
            .name("heartbeat".into())
            .spawn(move || {
                let enabled = move || actions::enabled(&cfg_path2);
                sender::heartbeat_loop(client, sp, be, st, Duration::from_secs(20), enabled, move |ack| {
                    actions::maintain_blocks(&act_dir, false);
                    // central policy (0.8.0): only applies together with the local key of each measure
                    {
                        let pol: serde_json::Value = serde_json::from_str(&ack.policy).unwrap_or_default();
                        let local = actions::enabled(&cfg_path);
                        execguard::apply_policy(pol["exec_guard"].as_str().unwrap_or("shadow"), local.iter().any(|k| k == "exec_guard"));
                        // SSH approval (0.9.0): offered phones, exceptions, signed decisions
                        sshapproval::on_ack(&act_dir, &ack.devices, &pol);
                        sshapproval::on_replies(&act_dir, &ack.approvals);
                    }
                    if !ack.actions.is_empty() {
                        let (list, allowed) = (ack.actions.clone(), actions::enabled(&cfg_path));
                        let (sp2, dir2, central2, st2) = (act_spool.clone(), act_dir.clone(), central.clone(), act_state.clone());
                        std::thread::spawn(move || {
                            for a in list {
                                // each ID at most once (repetition → reported again as "already executed")
                                let Some((ok, message)) = actions::execute_once(&a, &allowed, &dir2, &central2, &st2) else {
                                    continue; // currently running in another thread – its result follows
                                };
                                log(format!("Action {} #{}: {}", a.kind, a.id, message));
                                let _ = sp2.push(tyrosd_core::now_ns(), pb::envelope::Body::ActionResult(pb::ActionResult { id: a.id, ok, message }));
                            }
                        });
                    }
                    if ack.run_check {
                        log("Central server requests a compromise check");
                        CHECK_REQUESTED.store(true, Ordering::SeqCst);
                    }
                    // YARA rule pack: only signed, higher and from an allowed source (like the agent update)
                    if yara_on && !ack.rules_version.is_empty() {
                        yara_rules::on_ack(&ack.rules_version, &ack.rules_base, &sources, &data_dir);
                    }
                    // The central server only reports "version X available"; only signed + higher versions are installed
                    if !auto_update || ack.update_version.is_empty() || !update::version_gt(&ack.update_version, update::AGENT_VERSION) {
                        return;
                    }
                    if update::failed_version(&data_dir).as_deref() == Some(ack.update_version.as_str()) {
                        return; // this version has already been rolled back
                    }
                    if UPDATING.swap(true, Ordering::SeqCst) {
                        return; // already running
                    }
                    // Source: set locally (admin) or reported by the central server – the latter
                    // only if it is in the allowed list (protection against a compromised central server)
                    let base = match fixed_base.clone() {
                        Some(b) => b,
                        None if update::source_allowed(&ack.update_base, &sources) => ack.update_base.clone(),
                        None => {
                            if !WARNED_SOURCE.swap(true, Ordering::SeqCst) {
                                log(format!("Update source {} not allowed (update_sources) – ignored", ack.update_base));
                            }
                            UPDATING.store(false, Ordering::SeqCst);
                            return;
                        }
                    };
                    let dd = data_dir.clone();
                    std::thread::spawn(move || {
                        let r = update::check(&base, &dd).and_then(|m| match m {
                            Some(m) => {
                                // 0.9.13: own writes of the update are attributed to the agent (inotify hosts)
                                note_self_update(true);
                                let r = update::apply(&base, &m, &dd).map(|_| Some(m.version));
                                if r.is_err() {
                                    tyrosd_core::procinfo::end_self_update();
                                }
                                r
                            }
                            None => Ok(None),
                        });
                        match r {
                            Ok(Some(v)) => {
                                log(format!("Update to {v} installed – restarting"));
                                UPDATE_APPLIED.store(true, Ordering::SeqCst);
                                STOP.store(true, Ordering::SeqCst);
                            }
                            Ok(None) => UPDATING.store(false, Ordering::SeqCst),
                            Err(e) => {
                                log(format!("Update rejected: {e:#}"));
                                // do not retry on every heartbeat
                                std::thread::sleep(Duration::from_secs(3600));
                                UPDATING.store(false, Ordering::SeqCst);
                            }
                        }
                    });
                })
            })?;
    }
    let mon = Monitor::start(
        proc.clone(),
        MonitorOpts {
            backend: BackendChoice::Auto,
            roots: cfg.roots.clone(),
            scan: ScanConfig {
                roots: scan_roots,
                threads: auto_threads(0),
                rate_mb_s: None,
                low_prio: true,
                one_fs: false,
                full_hash: false,
                unknown_since: None,
                max_depth: None,
                note: None,
                pace: Default::default(),
            },
            scan_interval: Duration::from_secs(cfg.scan_interval_s.max(300)),
            start_scan: true,
            debounce: Duration::from_millis(300),
            unlimited_queue: false,
        },
    )?;
    let backend = mon.backend.to_string();
    *backend_shared.write().unwrap() = backend.clone();
    log(format!("Agent running · Host {} · Backend {} · central server {}", cfg.host_id, backend, cfg.server));
    // the previous run ended with a panic (0.9.12): report its last words before the start
    if let Some(words) = tyrosd_core::guard::take_last_words(&last_words) {
        log(format!("previous run ended with an internal error: {words}"));
        let _ = spool.push(tyrosd_core::now_ns(), pb::envelope::Body::Lifecycle(pb::Lifecycle { kind: "crash".into(), host: None, detail: words }));
    }
    spool.push(
        tyrosd_core::now_ns(),
        pb::envelope::Body::Lifecycle(pb::Lifecycle {
            kind: "start".into(),
            host: Some(tyrosd_transport::enroll::host_info(&backend)),
            // a rebuilt baseline after a damaged state file is NOT a first installation (0.9.18 review M1)
            detail: if let Some(h) = &state_healed {
                format!("state_healed baseline=rebuilt size={}", h.size)
            } else if first_run {
                "first_run".into()
            } else {
                String::new()
            },
        }),
    )?;
    // the damaged state file was replaced: everything learned about the monitored files is gone and the baseline is built
    // anew - changes made before that are accepted as normal. That must not be a silent reset: tell the central server
    // (lifecycle `state_healed`; the central server stores it as an event, an alert rule there is a separate decision)
    if let Some(h) = state_healed.as_ref().filter(|_| !state_healed_sent) {
        match spool.push_state_healed(h) {
            Ok(()) => {
                tyrosd_core::heal::clear_healed_marker(&state_path);
            }
            Err(e) => log(format!("state_healed could not be queued: {e:#} (the note {state_path}.healed stays; the next start reports it)")),
        }
    }
    // blocks lifted locally (`actions disable block_ip`) → tell the central server, so it can block these IPs again.
    // Checked every 15 s, not only at start: `actions enable|disable` changes the permissions of the running service
    // without a restart (lab run 05.12.2026: the note stayed on disk and was never sent).
    {
        let (sp, dd, st) = (spool.clone(), cfg.data_dir.clone(), stop.clone());
        std::thread::Builder::new().name("blocks-lifted".into()).spawn(move || {
            let mut round = 0u64;
            while !st.load(Ordering::Relaxed) {
                // 0.9.12: held processes continue after their hold time (default 30 min) unless released/killed before;
                // quarantine entries older than 30 days are removed (hourly)
                for m in procs::expire(&dd, tyrosd_core::now_ns() / 1_000_000_000) {
                    log(&m);
                    let _ = sp.push(tyrosd_core::now_ns(), pb::envelope::Body::Lifecycle(pb::Lifecycle { kind: "hold_expired".into(), host: None, detail: m }));
                }
                if round.is_multiple_of(240) {
                    let n = actions::prune_quarantine(&dd, tyrosd_core::now_ns() / 1_000_000_000);
                    if n > 0 {
                        log(format!("Quarantine: {n} entries older than 30 days removed"));
                    }
                }
                round += 1;
                let lifted = actions::take_lifted(&dd);
                if !lifted.is_empty() {
                    log(format!("{} lifted IP block(s) reported to the central server", lifted.len()));
                    let _ = sp.push(
                        tyrosd_core::now_ns(),
                        pb::envelope::Body::Lifecycle(pb::Lifecycle { kind: "blocks_lifted".into(), host: None, detail: lifted.join(",") }),
                    );
                }
                std::thread::sleep(Duration::from_secs(15));
            }
        })?;
    }

    // Renew the client certificate (security review K4): check daily, renew via mTLS once < 14 days remain
    {
        let client = Client::new(&cfg, true)?;
        let (cfg2, st) = (cfg.clone(), stop.clone());
        std::thread::Builder::new().name("cert-renew".into()).spawn(move || {
            let mut wait = Duration::from_secs(60);
            while !st.load(Ordering::Relaxed) {
                let t = std::time::Instant::now();
                while t.elapsed() < wait {
                    if st.load(Ordering::Relaxed) {
                        return;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
                wait = match tyrosd_transport::renew::maybe_renew(&cfg2, &client) {
                    Ok(None) => Duration::from_secs(24 * 3600),
                    Ok(Some(until)) => {
                        log(format!("Client certificate renewed – valid until {}", fmt_date(until)));
                        Duration::from_secs(24 * 3600)
                    }
                    Err(e) => {
                        let left = tyrosd_transport::renew::days_left(&cfg2).map(|d| format!("{d} days")).unwrap_or_else(|_| "unknown".into());
                        log(format!("Certificate renewal failed (remaining validity {left}): {e:#} – retrying in 1 h"));
                        Duration::from_secs(3600)
                    }
                };
            }
        })?;
    }
    // SSH logins
    {
        let (sp, st) = (spool.clone(), stop.clone());
        std::thread::Builder::new().name("auth".into()).spawn(move || {
            tyrosd_source_auth::run(st, move |e| {
                let _ = sp.push(tyrosd_core::now_ns(), pb::envelope::Body::Login(e));
            })
        })?;
    }
    // Decoy credentials: report opening of the decoy files (decoy plan, phase 1); secret addresses are
    // checked by the access-log analysis
    {
        let sp = spool.clone();
        let r = decoy::start_watch(&cfg.data_dir, move |id, path, pid| {
            let p = tyrosd_core::procinfo::lookup(pid);
            let comm = p.comm.clone().unwrap_or_default();
            // Backup and scanning programs routinely read everything – notice only
            let routine = decoy::routine_reader(&comm);
            let d = pb::Detection {
                rule: "decoy_read".into(),
                severity: if routine { "low" } else { "high" }.into(),
                title: format!("Decoy file read by {comm}"),
                detail: format!("{path}\nProgram: {}\nProcess chain: {}", p.exe.clone().unwrap_or_default(), p.chain.join(" ← ")),
                pid: pid.max(0) as u32,
                exe: p.exe.clone().unwrap_or_default(),
                proc_chain: p.chain.clone(),
                key: format!("decoy:{id}"),
            };
            let _ = sp.push(tyrosd_core::now_ns(), pb::envelope::Body::Detection(d));
        });
        match r {
            Ok(()) => log(format!("Decoys: {} active", decoy::load(&cfg.data_dir).len())),
            Err(e) => log(format!("Decoy watch not available: {e}")),
        }
    }
    // E8: credential files (/etc/shadow, private SSH keys) read by a program that never did before (learned profile)
    {
        let sp = spool.clone();
        let r = credaccess::start(&cfg.data_dir, move |path, p| {
            let comm = p.comm.clone().unwrap_or_default();
            let exe = p.exe.clone().unwrap_or_default();
            let web = p.chain.iter().skip(1).any(|c| c.starts_with("php") || matches!(c.as_str(), "apache2" | "httpd" | "nginx" | "lsphp" | "frankenphp"));
            let class = credaccess::class(&path);
            let what = match class {
                "shadow" => "Password database",
                "ssh_key" => "Private SSH key",
                "sudoers" => "Sudo rules",
                _ => "Access token file",
            };
            // sudo rules hold no secret themselves (who may become root) – medium; secrets and keys – high
            let d = pb::Detection {
                rule: "credential_access".into(),
                severity: if web { "critical" } else if class == "sudoers" { "medium" } else { "high" }.into(),
                title: format!("{what} read by {comm}"),
                detail: format!("{path}\nProgram: {exe}\nProcess chain: {}\nThis program has never read this kind of file on this server before – attackers search for password hashes and SSH keys to move on to other servers", p.chain.join(" ← ")),
                pid: p.pid.max(0) as u32,
                exe: exe.clone(),
                proc_chain: p.chain.clone(),
                key: format!("{path}|{exe}"),
            };
            let _ = sp.push(tyrosd_core::now_ns(), pb::envelope::Body::Detection(d));
        });
        match r {
            Ok(n) => log(format!("Credential files: {n} watched")),
            Err(e) => log(format!("Credential file watch not available: {e}")),
        }
    }
    // M1 – execution guard: no program start from temporary/upload folders (trial mode until enforced centrally + locally)
    {
        let sp = spool.clone();
        let roots = std::sync::Mutex::new((std::time::Instant::now() - Duration::from_secs(3600), Vec::<String>::new()));
        let webroots = move || {
            let mut r = roots.lock().unwrap_or_else(|e| e.into_inner());
            if r.0.elapsed() > Duration::from_secs(300) {
                *r = (std::time::Instant::now(), decoy::webroots());
            }
            r.1.clone()
        };
        match execguard::start(webroots, move |d| {
            let _ = sp.push(tyrosd_core::now_ns(), pb::envelope::Body::Detection(d));
        }) {
            Ok(()) => log("Execution guard: temporary and upload folders watched (trial mode unless enforced)"),
            Err(e) => log(format!("Execution guard not available: {e}")),
        }
    }
    // Access logs (nginx/Apache): webshell requests, sensitive files, WordPress logins
    {
        let (sp, st, recent) = (spool.clone(), stop.clone(), recent_php.clone());
        let rp = recent_path.clone();
        let (weblog_config, weblog_initial) = (config.to_string(), cfg.weblogs.clone());
        std::thread::Builder::new().name("weblog".into()).spawn(move || {
            let saver = {
                let (recent, st) = (recent.clone(), st.clone());
                std::thread::spawn(move || {
                    let mut last = std::time::Instant::now();
                    while !st.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_secs(5));
                        if last.elapsed() >= Duration::from_secs(600) {
                            recent.save(&rp);
                            last = std::time::Instant::now();
                        }
                    }
                    recent.save(&rp);
                })
            };
            // logs added by hand (`tyrosecd weblog add`): read from the configuration; on a read error the last list stays
            let manual = {
                let (path, last) = (weblog_config.clone(), std::sync::Mutex::new(weblog_initial));
                move || {
                    let mut l = last.lock().unwrap_or_else(|e| e.into_inner());
                    if let Ok(c) = AgentConfig::load(&path) {
                        *l = c.weblogs;
                    }
                    l.clone()
                }
            };
            tyrosd_source_weblog::run(st, recent, manual, move |o| {
                let body = match o {
                    tyrosd_source_weblog::Out::Detect(d) => pb::envelope::Body::Detection(d),
                    tyrosd_source_weblog::Out::Login(l) => pb::envelope::Body::Login(l),
                };
                let _ = sp.push(tyrosd_core::now_ns(), body);
            });
            let _ = saver.join();
        })?;
    }
    // Metrics
    {
        let (sp, st) = (spool.clone(), stop.clone());
        let every = Duration::from_secs(cfg.metrics_interval_s.clamp(5, 60));
        std::thread::Builder::new().name("metrics".into()).spawn(move || {
            let mut c = tyrosd_metrics::Collector::default();
            while !st.load(Ordering::Relaxed) {
                std::thread::sleep(every);
                if let Some(p) = c.sample() {
                    let _ = sp.push(tyrosd_core::now_ns(), pb::envelope::Body::Metrics(pb::MetricBatch { points: vec![p] }));
                }
            }
        })?;
    }
    // Server inventory: collect every 10 min, send on change (otherwise every 6 h)
    {
        let (sp, st) = (spool.clone(), stop.clone());
        let every = cfg.inventory_interval_s.clamp(30, 86400);
        let (dd_atrest, yara_atrest) = (cfg.data_dir.clone(), cfg.yara);
        std::thread::Builder::new().name("inventory".into()).spawn(move || {
            let mut last = String::new();
            let mut last_sent = std::time::Instant::now();
            std::thread::sleep(Duration::from_secs(20));
            while !st.load(Ordering::Relaxed) {
                // Locations for decoys and app detection: same as for placing and write permission (incl. web server configuration)
                // scan of existing files: at most once a day, in a child process (no thread of its own)
                if yara_atrest {
                    atrest::tick(&dd_atrest, &sp, decoy::webroots);
                }
                let inv = tyrosd_inventory::collect_in(decoy::webroots());
                // app roots for the deploy detection (process starts)
                tyrosd_detect::set_app_roots(inv.apps.iter().map(|a| a.root.clone()).collect());
                // 0.9.15: health of the agent itself – IP blocks (set/failed, last error) and the service unit (limits,
                // enabled, foreign drop-ins, freezes); a change of state resends at once, counters alone do not
                let mut inv = inv;
                let (block, unit) = (actions::block_health(), selfguard::view());
                inv.agent_state = format!("{}|{}|{:?}", block.broken(), block.last_error, unit.findings());
                inv.agent = serde_json::to_value(serde_json::json!({ "block": block, "unit": unit })).ok();
                let fp = tyrosd_inventory::fingerprint(&inv);
                if fp != last || last_sent.elapsed() > Duration::from_secs(6 * 3600) {
                    if let Ok(js) = serde_json::to_vec(&inv) {
                        let z = zstd::encode_all(&js[..], 3).unwrap_or_default();
                        let _ = sp.push(tyrosd_core::now_ns(), pb::envelope::Body::Inventory(pb::InventoryReport { json_zstd: z }));
                        last = fp;
                        last_sent = std::time::Instant::now();
                    }
                }
                for _ in 0..every {
                    if st.load(Ordering::Relaxed) {
                        break;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        })?;
    }
    // Detections: process starts (proc connector), reverse shell, SMTP/mining connections (stage C)
    {
        let sp = spool.clone();
        tyrosd_detect::run(&STOP, move |d| {
            // queue first, log afterwards: a failing log write must never cost the detection (purple-team test
            // 2026-12-02: the log line of `auditctl -D` was written before queueing and lost when the agent aborted)
            let line = format!("Detection [{}] {}", d.severity, d.title);
            match sp.push(tyrosd_core::now_ns(), pb::envelope::Body::Detection(d)) {
                Ok(seq) => log(format!("{line} – queued (seq {seq})")),
                Err(e) => log(format!("{line} – not queued: {e:#}")),
            }
        });
    }
    // Self-protection (0.9.15, RB-3): throttled limits, disabled/masked service, foreign drop-ins, freezes
    {
        let sp = spool.clone();
        selfguard::start(&cfg.data_dir, stop.clone(), move |d| {
            let _ = sp.push(tyrosd_core::now_ns(), pb::envelope::Body::Detection(d));
        });
    }
    // Service limits of older installations (0.9.12): once, 60 s after the start – only the exact old defaults of
    // install.sh are raised to the current ones (no restart); outdated settings are reported
    {
        let sp = spool.clone();
        std::thread::Builder::new().name("unit-limits".into()).spawn(move || {
            std::thread::sleep(Duration::from_secs(60));
            if let Some(m) = unitlimits::refresh() {
                log(&m);
                let _ = sp.push(tyrosd_core::now_ns(), pb::envelope::Body::Lifecycle(pb::Lifecycle { kind: "unit_limits".into(), host: None, detail: m }));
            }
        })?;
    }
    // Confirm the update once the agent has been running stably for 2 min
    {
        let (sp, dd) = (spool.clone(), cfg.data_dir.clone());
        std::thread::Builder::new().name("update-confirm".into()).spawn(move || {
            std::thread::sleep(Duration::from_secs(120));
            if let Some((from, to)) = update::confirm(&dd) {
                log(format!("Update {from} → {to} confirmed"));
                let _ = sp.push(
                    tyrosd_core::now_ns(),
                    pb::envelope::Body::Lifecycle(pb::Lifecycle { kind: "updated".into(), host: None, detail: format!("{from} → {to}") }),
                );
            }
        })?;
    }
    // Compromise check (master plan 21.2): after the first baseline, then daily
    // and on request from the web interface (via the heartbeat response)
    {
        let (sp, stt, dd) = (spool.clone(), state.clone(), cfg.data_dir.clone());
        std::thread::Builder::new().name("check".into()).spawn(move || {
            while !stt.is_complete() && !STOP.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_secs(5));
            }
            let daily = Duration::from_secs(24 * 3600);
            // Time of the last check survives restarts (up to 0.4.12 the day started anew on every restart – with
            // frequent updates/restarts the check did not run for days)
            let stamp = std::path::Path::new(&dd).join("last_check");
            let saved = std::fs::read_to_string(&stamp).ok().and_then(|s| s.trim().parse::<u64>().ok())
                .map(|t| std::time::UNIX_EPOCH + Duration::from_secs(t));
            let mut last = if first_run { None } else { Some(saved.unwrap_or_else(std::time::SystemTime::now)) };
            while !STOP.load(Ordering::Relaxed) {
                let due = last.map(|t| t.elapsed().map(|e| e >= daily).unwrap_or(false)).unwrap_or(true);
                let asked = CHECK_REQUESTED.swap(false, Ordering::SeqCst);
                if due || asked {
                    log(if asked { "Compromise check (requested) …" } else { "Compromise check …" });
                    // state of the package/theme hashes (sent only when changed, otherwise every 7 days) in the data folder
                    // same webroots as the inventory (web server configuration incl. non-standard docroots),
                    // otherwise applications outside /var/www are never checked
                    // 0.9.12: the check parses many foreign files (git index, composer, WordPress) – a panic there costs
                    // this report, not the agent
                    let cc = tyrosd_check::CheckConfig { webroots: decoy::webroots(), state_dir: Some(dd.clone()), ..Default::default() };
                    match tyrosd_core::guard::isolated("compromise check", || tyrosd_check::run(cc)) {
                        Some(report) => {
                            log(format!("Compromise check done: {} findings", report.findings.len()));
                            if let Ok(js) = serde_json::to_vec(&report) {
                                let z = zstd::encode_all(&js[..], 3).unwrap_or_default();
                                let _ = sp.push(tyrosd_core::now_ns(), pb::envelope::Body::Check(pb::CheckReport { json_zstd: z }));
                            }
                        }
                        None => log("Compromise check aborted by an internal error – next attempt at the next interval"),
                    }
                    let now = std::time::SystemTime::now();
                    last = Some(now);
                    if let Ok(d) = now.duration_since(std::time::UNIX_EPOCH) {
                        let _ = std::fs::write(&stamp, d.as_secs().to_string());
                    }
                }
                std::thread::sleep(Duration::from_secs(5));
            }
        })?;
    }

    mon.run_until_stop()?;
    let _ = spool.push(
        tyrosd_core::now_ns(),
        pb::envelope::Body::Lifecycle(pb::Lifecycle { kind: "stop".into(), host: None, detail: if UPDATE_APPLIED.load(Ordering::SeqCst) { "update".into() } else { format!("SIGTERM{}", monitor::stopped_by()) } }),
    );
    stop.store(true, Ordering::Relaxed);
    // 0.9.18 (F2): wait for the sender at most 6 s. It may sit in a request to a central server that does not answer (connect
    // timeout 10 s, read timeout 60 s); the spool keeps whatever was not delivered. Before, the stop took 36–90 s and ended with
    // SIGKILL after systemd's timeout.
    let wait_until = Instant::now() + Duration::from_secs(6);
    while !sender_thread.is_finished() && Instant::now() < wait_until {
        std::thread::sleep(Duration::from_millis(100));
    }
    if sender_thread.is_finished() {
        let _ = sender_thread.join();
    } else {
        log("stop: sender still busy with a request to the central server – continuing, undelivered messages stay in the spool");
    }
    let _ = spool.sync();
    spool.flush_hwm(); // review N3: the high-water mark of the chain is current when the agent ends in order
    log("Agent stopped");
    if UPDATE_APPLIED.load(Ordering::SeqCst) {
        std::process::exit(75); // systemd (Restart=on-failure) starts the new binary
    }
    Ok(())
}

/// Unix seconds → "DD.MM.YYYY" (UTC)
fn fmt_date(ts: i64) -> String {
    // Days since 1970 → date (algorithm by Howard Hinnant)
    let z = ts.div_euclid(86400) + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{d:02}.{m:02}.{y}")
}

static UPDATING: AtomicBool = AtomicBool::new(false);
static WARNED_SOURCE: AtomicBool = AtomicBool::new(false);
static UPDATE_APPLIED: AtomicBool = AtomicBool::new(false);
static CHECK_REQUESTED: AtomicBool = AtomicBool::new(false);

fn probe() -> Result<()> {
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string();
    let btf = std::path::Path::new("/sys/kernel/btf/vmlinux").exists();
    let fan = tyrosd_source_fanotify::probe();
    let limit = std::fs::read_to_string("/proc/sys/fs/inotify/max_user_watches").unwrap_or_default().trim().to_string();
    let init = std::fs::read_to_string("/proc/1/comm").unwrap_or_default().trim().to_string();
    let os = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let os = os.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).unwrap_or("").trim_matches('"').to_string();
    let pm = ["dpkg", "rpm", "apk", "pacman", "zypper"].into_iter().filter(|b| tyrosd_check::pkg::which(b)).collect::<Vec<_>>();
    let mounts: Vec<String> = tyrosd_source_fanotify::mounts()
        .into_iter()
        .filter(|m| {
            !matches!(
                m.fstype.as_str(),
                "proc" | "sysfs" | "cgroup" | "cgroup2" | "devpts" | "mqueue" | "debugfs" | "tracefs" | "securityfs" | "pstore" | "bpf" | "autofs"
                    | "fusectl" | "configfs" | "hugetlbfs" | "binfmt_misc" | "nsfs" | "devtmpfs"
            )
        })
        .map(|m| format!("{} {}", m.mount_point, m.fstype))
        .collect();
    let v = serde_json::json!({
        "os": os,
        "kernel": kernel,
        "btf": btf,
        "fanotify_dfid_name": fan.is_ok(),
        "fanotify_error": fan.err().map(|e| format!("{e:#}")),
        "inotify_max_user_watches": limit,
        "pid1": init,
        "package_managers": pm,
        "selinux": std::fs::read_to_string("/sys/fs/selinux/enforce").ok().map(|s| s.trim().to_string()),
        "apparmor": std::path::Path::new("/sys/kernel/security/apparmor").exists(),
        "psi": std::path::Path::new("/proc/pressure/cpu").exists(),
        "journald": std::path::Path::new("/run/systemd/journal").exists(),
        "wtmpdb": std::path::Path::new("/var/lib/wtmpdb/wtmp.db").exists(),
        "mounts": mounts,
        "expected_backend": if tyrosd_source_fanotify::probe().is_ok() { "fanotify" } else { "inotify" },
    });
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}

#[cfg(test)]
mod eicar_tests {
    use super::*;

    #[test]
    fn eicar_file_any_extension_only_standard_form() {
        let dir = std::env::temp_dir().join(format!("eicar-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let s = format!("{}{}", r"X5O!P%@AP[4\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
        let f = |name: &str, body: &str| {
            let p = dir.join(name);
            std::fs::write(&p, body).unwrap();
            p.to_string_lossy().into_owned()
        };
        assert!(eicar_file(&f("a.txt", &s)));
        assert!(eicar_file(&f("b.jpg", &format!("{s}\r\n  "))));
        assert!(!eicar_file(&f("c.txt", &format!("x{s}"))), "must start with the string");
        assert!(!eicar_file(&f("d.txt", &format!("{s} more text"))), "only whitespace after it");
        assert!(!eicar_file(&f("e.txt", "hello")));
        assert!(!eicar_file(&dir.join("missing").to_string_lossy()));
        std::fs::remove_dir_all(&dir).ok();
        assert!(web_dir("/var/www/html/wp-content/uploads/x.txt") && !web_code("/var/www/html/wp-content/uploads/x.txt"));
        assert!(web_code("/var/www/html/x.PHP") && !web_dir("/home/u/x.txt"));
    }
}

#[cfg(test)]
mod backup_delete_tests {
    use super::*;
    use tyrosd_core::{Backend, Event, Op};

    fn del(path: &str, comm: &str, chain: &[&str]) -> Event {
        Event {
            ts_ns: 1,
            first_ts_ns: 1,
            backend: Backend::Inotify,
            op: Op::Delete,
            path: path.into(),
            old_path: None,
            pid: Some(0),
            exe: Some(format!("/usr/bin/{comm}")),
            comm: Some(comm.into()),
            proc_chain: chain.iter().map(|c| c.to_string()).collect(),
            mode: None,
            base_hash: None,
            new_hash: None,
            diff_lines: None,
            diff_bytes: None,
            meta: None,
            note: None,
            diff: None,
            patch: None,
            content: None,
            stored_hash: None,
        }
    }

    /// A2-4: rsync's temporary files in a backup folder are no deleted backups; real backup files deleted by rsync --delete still are
    #[test]
    fn rsync_temp_files_do_not_raise_backup_deleted() {
        let d = std::env::temp_dir().join(format!("a2-backup-del-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let spool = Arc::new(Spool::open(d.join("s.redb").to_str().unwrap(), 1 << 20).unwrap());
        let sink = RansomSink::new(spool.clone());
        for i in 0..40 {
            sink.emit(&del(&format!("/srv/backup/daily/.site-{i}.tar.gz.Ab12C{}", i % 10), "rsync", &["rsync", "sshd"]));
        }
        assert_eq!(spool.stats().items, 0, "temporary files removed by a transfer: no detection");
        // the same names deleted by a shell: still counted
        let sink2 = RansomSink::new(spool.clone());
        for i in 0..40 {
            sink2.emit(&del(&format!("/srv/backup/daily/.site-{i}.tar.gz.Ab12C{}", i % 10), "rm", &["rm", "bash"]));
        }
        assert!(spool.stats().items >= 1, "deleted by rm (not a transfer): reported");
        // real backup archives removed by rsync --delete: still reported
        let spool2 = Arc::new(Spool::open(d.join("s2.redb").to_str().unwrap(), 1 << 20).unwrap());
        let sink3 = RansomSink::new(spool2.clone());
        for i in 0..40 {
            sink3.emit(&del(&format!("/srv/backup/daily/site-{i}.tar.gz"), "rsync", &["rsync", "sshd"]));
        }
        assert!(spool2.stats().items >= 1, "real backups deleted by rsync --delete outside a job: reported");
        let _ = std::fs::remove_dir_all(&d);
    }
}
