//! `tyrosecd commands`: every command an admin types on the server, grouped, each with how to undo it.
//! Same overview as in the control center ("Commands on the server") and in README.md.

pub const OVERVIEW: &str = r#"tyrosecd – commands on the server (all as root)

SETUP
  tyrosecd enroll --token-file FILE          enrol with the control center (one-time token)
  tyrosecd update [--check]                  install a newer signed version (--check: only look)
  install.sh --uninstall [--purge]           remove the agent (--purge: also its data)

DIAGNOSTICS (read only)
  tyrosecd check [--json]                    compromise check without the control center
  tyrosecd inventory [--json]                services, processes, open ports, firewall
  tyrosecd probe                             what this system supports (backends)
  tyrosecd actions status                    which actions are allowed on this server
  tyrosecd ssh-approval status               SSH approval, confirmed phones, exceptions
  tyrosecd devices list                      phones confirmed here / registered in the app
  tyrosecd safe-mode status                  is safe mode on?
  tyrosecd weblog list                       access logs read for web attack detection, web servers seen
  tyrosecd ebpf probe|tls                  eBPF capability of this kernel (level A-D, reason) | TLS readability of the web servers (read only, nothing is attached)
  tyrosecd tls status|enable|disable|scan|shadow  TLS observer for web servers (OFF by default, observer only, shadow mode): switch, state, findings

ACCESS LOGS – only needed when the agent does not find a web server's log by itself
  tyrosecd weblog add PATH…                  also read this access log (combined/common format)
    undo: tyrosecd weblog remove PATH

DEPLOY WINDOW (changes are marked as deploy, no alerts for them)
  tyrosecd deploy start [--minutes N] [--path P]     undo: tyrosecd deploy end
                                                      (ends by itself after N minutes, default 30)

ACTIONS FROM THE CONTROL CENTER – every one is off until allowed here
  tyrosecd actions enable                    restore, quarantine, block_ip, decoy
  tyrosecd actions enable harden             one-click hardening (wp-config, .htaccess)
  tyrosecd actions enable exec_guard         execution guard for /tmp, /dev/shm, upload folders
  tyrosecd actions enable procs              freeze / continue / kill processes
  tyrosecd actions enable isolate            network isolation of the server
  tyrosecd actions enable block_http         block attacker addresses for web traffic only (ports 80/443), IPv6 as /64.
                                             Starts in SHADOW mode: checks every request and only reports "would block";
                                             real blocks need http_block_enforce = true in agent.toml (lab/own servers first)
  tyrosecd actions enable restore --path DIR allow restoring in an extra folder
    undo: tyrosecd actions disable KIND      (without KIND: all actions off)
          active blocks/isolation/holds end with it; files stay as they are
  tyrosecd actions refresh                   rewrite write permissions after new webroots
                                             (then: systemctl restart tyrosecd)

SSH LOGIN APPROVAL BY PHONE
  tyrosecd devices add CODE                  confirm a phone (code shown in the app)
    undo: tyrosecd devices remove CODE
  tyrosecd ssh-approval enable               logins wait for approval in the app
                                             (undone automatically after 5 min without an approved test login)
    undo: tyrosecd ssh-approval disable
  tyrosecd ssh-approval allow-user NAME      user logs in without asking (deploy, backup)
    undo: tyrosecd ssh-approval remove-user NAME
  tyrosecd ssh-approval allow-net NET        address/network logs in without asking (203.0.113.0/24)
    undo: tyrosecd ssh-approval remove-net NET

EMERGENCY
  tyrosecd safe-mode on                      switch off every active rule now (IP blocks, isolation,
                                             execution guard, held processes, SSH approval)
    undo: tyrosecd safe-mode off
  Safe mode also switches on by itself when the control center is unreachable for 10 minutes,
  and off again when it answers.
"#;
