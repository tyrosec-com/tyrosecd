# Changelog

Each version listed here corresponds exactly to the Git tag `v<version>` and to the signed binary under
`https://get.tyrosec.com/releases/<version>/` (rebuild: [VERIFY.md](VERIFY.md)).

## 0.9.18
- Fewer false alarms, detection not weaker:
  - `backup_deleted` / `mass_delete`: framework build output (`.next`, `.nuxt`, `.svelte-kit`, `.angular`, `.turbo`, `.output`,
    `node_modules`, `__pycache__`; whole folder names, any case) is no backup, even if a route or package inside is called
    `backups`. A build folder below a real backup folder (`/srv/backups/site/.next/...`) stays a backup – the same rule for
    all eight names (`/srv/backups/node_modules/x` and `/srv/backups/__pycache__/x` are backups, `/app/node_modules/backups/x` is not).
  - `web_sensitive_file_served`: a catch-all page that answers a dump address with a tiny placeholder and status 200 is no
    longer reported as a leak. The rule only applies to dump and archive addresses (`.sql`, `.sql.gz`, `.dump`, `backup.zip`, …)
    and only when fewer than 1 KiB and less than 1 % of a file of 4 KiB or more were served; small, highly sensitive files
    (`.env`, `.git/config`, `wp-config.php.bak`, `.htpasswd`, …) stay a hit even with a few served bytes; such an answer is reported once per website and size as `info` ("possible placeholder", amount served),
    not dropped. Larger partial answers (aborted downloads) stay `high`, with the amount served in the detail. Requests of
    the tyrosec exposure check are never treated as placeholders.
  - `webroot_code_outside_deploy` (control center): changes below `releases/<date[-time][-commit]>/` are bundled per release
    folder, but only for dependency and build output folders (`node_modules`, `.next`, `.nuxt`, `.output`; allowlist). Every
    other folder gets an alert per first and second sub folder with the path in the detail (`<release>/vendor/<package>/`,
    `<release>/app/Http/`), so a web shell in `vendor/evil/` is never swallowed by the alert of a legitimate deploy.
    Web-reachable or writable folders on any level (`public`, `uploads`, `storage`, `wp-content`, `wp-includes`, `htdocs`,
    `files`, `media`, `images`, `tmp`, `admin`, `static`, `cache`, …) always get an alert of their own folder. Severity
    unchanged; path tricks (`..`, `//`) are not bundled.
  - Control center, chain gap after a self-healed spool: the downgrade now needs agent 0.9.18 or newer, a plausible jump
    (`last_seq + 1 < seq <= max(last_seq, now + 1 day) + 10 000 000`) and the marker text at the end of the detail, and is
    **`high`** (not `medium`); one downgrade per host and hour, any further gap stays `critical`. A sequence number above
    `i64::MAX / 2` is dropped with a critical alert and never becomes the known position (a forged number cannot blind a host).
  - Control center, new alert `seq_regress` (high, at most one per host and hour): an agent that sends a sequence number far
    below the known one (more than 100 000 below, or 1 after more than 1 000 known elements – spool deleted, reinstall with the
    same certificate, wrong clock) is no longer dropped silently. Normal repeats after a lost acknowledgement raise nothing.
  - Control center: a resolved alert no longer hides later condensed alerts (`state_healed`, `ingest_rejected`, `alert_budget`,
    `seq_regress`) of the same hour; the first detail stays, only the counter grows.
  - Translations: `alert.title.chain_gap.v` was defined twice in all language files (the later one won, the critical title
    showed in German); the spool title is now `alert.title.chain_gap.reseed`, and a test finds duplicate keys.
- Fix (stability, found by the 0.9.17 stress test, present since 0.9.16 and earlier): a damaged data file no longer keeps
  the agent from starting. A truncated, empty or garbage `state.redb`/`spool.redb` (redb panicked or refused to open, systemd
  restarted the agent every 10 s for ever) is **moved aside** to `<name>.corrupt-<unix time>` (not deleted at once; at most 3 copies per
  file, each kept only while it fits into a quarter of the free space – a copy that does not fit is removed and the log says so;
  only the agent's own copies are ever touched, recognised by the exact name `<name>.corrupt-<unix time>[-<n>]`, any other
  file is left alone; no more than 3 times per hour) and rebuilt: the state is re-learned by the first scan, the spool
  starts empty. The messages of a damaged spool are lost; the central server is told with a `spool_dropped` message
  (`reason=corrupt_spool`) and sees one "gap in the event chain". The new chain starts above anything the central server can
  have (highest `seq` ever known, kept in the side file `spool.redb.hwm`, plus 1 000 000; at least the Unix time), so nothing
  new is mistaken for a duplicate; a durable marker `spool.redb.reseed` makes sure of that even if the healing is
  interrupted (second step fails, process ends) – the next start completes it. A damaged state file is reported to the
  central server as well (lifecycle `state_healed`, and the `start` detail says `state_healed baseline=rebuilt` instead of
  `first_run`), so the rebuilt baseline is not a silent reset.
  Hardening of this healing after the second stability review:
  - A rebuilt state file is no longer reported only after the monitoring has been set up (minutes on large servers): a durable
    note `state.redb.healed` is written before the damaged file is moved aside, `state_healed` is queued and made durable right
    after the spool is open, and the note is removed only then. An end of the process in between (kill, update, power loss)
    can no longer turn the rebuilt baseline into a silent `first_run`.
  - A spool file that has vanished without damage (removed, lost after a power failure) while the side file
    `spool.redb.hwm` still knows the chain is treated like a healing: the new chain continues above the known one and
    `spool_dropped` with `reason=missing_spool` is sent (before, it restarted at 1 and the central server skipped everything
    as duplicates). The central server deliberately rates this `spool_dropped` marker as a **critical** `chain_gap` (it is not
    downgraded like `reason=corrupt_spool`): a spool file that has vanished can also be tampering.
  - On a full disk the small marker no longer prevents the healing: the agent's own old `.corrupt-` copies are removed
    (oldest first, one at a time, the newest only if nothing else frees enough room; names and sizes are logged) and the write
    is repeated. The side file `spool.redb.hwm` is also written after every 100 000 messages (at most every 5 s),
    at an orderly stop, and a failing write is logged (at most every 10 min).
  - Side files (`.reseed`, `.hwm`, `.healed`) are only read when they are regular files of at most 4 KB (a FIFO or a huge file
    can no longer block or fill the start). Copies of damaged files with a time stamp in the future neither count towards the
    "3 per hour" limit nor push the real copy out. A failed compaction can no longer make a healthy spool look damaged.
  - `TYROSD_RETRY_GIVE_UP_S` (test hook) is limited to 60 s … 24 h in release builds. Only the two waits for the data directory
    (`state.redb`, `spool.redb`) that end with a **disk-full, quota, read-only, busy, file-locked or flapping-disk** error
    (`ENOSPC`, `EDQUOT`, `EROFS`, `EBUSY`, "database already open", "damaged again 3 times within the last hour") no longer count as
    a failed start of a self-update, and only for the first 4 waits per update (the number is kept in the update marker and
    survives restarts); after that every start counts again and the rollback to the previous version can happen (about 2 hours
    of a full disk). Permission, missing-file and descriptor errors (`EACCES`, `EPERM`, `ENOENT`, `EMFILE`) are **not** forgiven: they
    are what a defect of a new version looks like, and every other kind of failed start counts as before. Verified with a real
    systemd unit (container): full or read-only data directory – no rollback, the new version runs once it is free; crash loop,
    `EACCES` and the 4-wait limit – rollback to the old version at the third counted start.
  - Without systemd the update marker is written atomically (an empty or cut-short marker counts as "no marker" and is removed), a
    reported `state.redb.healed` note that cannot be removed is marked as reported instead of being reported at every start.
- Fix: an unusable data directory (read-only, full, permission, file locked) no longer causes a restart storm with core dumps.
  The agent waits inside its process with a growing pause (10 s, 20 s, … at most 5 min), logs the reason once (again after
  30 min or when it changes) and starts by itself as soon as the directory works; SIGTERM ends the wait. After 20 minutes in
  total the start ends with an error and systemd starts the agent again (a service keeps the mounts it was started with, so a
  directory made writable later would otherwise stay read-only for it): one restart about every 20 min.
- Fix: `systemctl stop` took 36–90 s (sometimes SIGKILL after the timeout) while the central server was unreachable, because
  the sender slept up to 60 s between retries without looking at the stop request. The pause is now interruptible and a
  stop waits for the sender at most 6 s (it never delivers more than it can; the rest stays in the spool).
- Fix: the spool no longer stays broken after a full data directory ("Previous I/O error … re-open the database" until
  the next restart): the file is reopened (at most every 30 s, with at least 8 MB free). The log lines "spool error" and
  "spool full" are throttled (once per 10 min instead of one per message/round).
- Changed: the hard spool limit (`spool_max_mb`) is 128 MB by default (was 512 MB; one constant, `DEFAULT_HARD_MAX`) and at most
  5 % of the free space (was 10 %). With heavy file churn (about 20 MB/hour) 128 MB is only about 6 hours of central-service
  outage before the oldest file events are discarded (and reported as `spool_dropped`). `install.sh` does not write
  `spool_max_mb`: every existing server gets the new default; set `spool_max_mb` in `agent.toml` for a longer buffer.
  The soft limit (`spool_mb`, contents/diffs are omitted above it) is now at most 75 % of the hard limit, so omitting contents
  comes before discarding messages again.
  While discarding, the spool file grows to about 4 times its content (measured: 270 MB for a 64 MB limit), so 512 MB could mean
  a 2 GB file; now at most about 512 MB. Discarding order is unchanged (file events, contents, metrics, inventory first;
  logins, detections, check results, action results last) and so is the `spool_dropped` message. An explicit `spool_max_mb`
  in `agent.toml` stays as set. A spool file that is far larger than its content (> 32 MB and > 3 times) is compacted once at
  the start. The stored diff bases (`cache_mb`, 500 MB by default, the main part of `state.redb`) never take more than a
  tenth of the free space of the data partition (at least 32 MB; logged when reduced) – only small disks are affected.
- Fix: a damaged `hashes.bin` is now reported in the log by the scan of existing files (it used to switch the hash check
  off silently).

## 0.9.17
- New: "is the firewall effective?". The inventory firewall entry carries `effective` (true/false, omitted when it cannot
  be judged) and `reason` (`default_deny`, `catch_all_drop`, `policy_accept`, `docker_only`, `blocklist_only`,
  `empty_chains`, `ufw_inactive`, `partial`, `unknown`, `unreadable`). The ruleset text is evaluated (iptables filter table
  with jump chains, nft input chains, firewalld zone target, ufw); text only, no new commands, no regex, no threads.
  Older control centers ignore the new fields. In the control center a firewall that has rules but does not protect
  (policy ACCEPT with only Docker chains or block lists, empty chains behind ufw, inactive ufw) now costs the same 25
  points as "no firewall" (before: 15 for policy ACCEPT) and creates the task "firewall does not protect" with the
  warning to allow SSH before enabling.
- Fix: the INPUT policy is read from the `filter` table of `iptables-save` (a leading `:INPUT ACCEPT` of the `nat` table
  was taken for it, typical on Docker hosts); with several nft input chains a `drop` is no longer overwritten by a later
  `accept` chain.
- New listener risk list entries: 33060 (MySQL X), 11434 (Ollama), 8888 (Java), 9980/9983 (Collabora).
- New detections in trial run (14 days, shadow only, no automatic action): `dns_exfil`, `file_upload`, `protection_off`,
  `traces_wiped`, `service_killed`, `archive_chain` (agent, `detect:<name>`) and `shell_profile_ext` (more shell start
  files, in the control center's ingest). They are evaluated only when no older rule matched, so existing alerts do not
  change. Command lines only; the only reads are `/proc/<pid>/comm` of PIDs named by `kill` and the stdin link of an uploader.
- New: 27 recommendations (`hint_*`, hardening category, severity always `info`, read only): sysctl values (rp_filter,
  redirects, syncookies, kptr_restrict, dmesg_restrict, ptrace_scope, suid_dumpable, protected links, ip_forward, ASLR),
  explicit weak sshd settings, `.rhosts`/`hosts.equiv`, home directory modes, `noexec` on /tmp, sticky bit, volatile
  journal, auditd without rules, missing logrotate, legacy inetd services, unneeded services, SNMP default community
  and more. They never reduce the security score and never raise an alert; the control center shows them in the group
  "Recommendations" and they can be marked as intended.
- New: list of known malware hashes. The signed rule package can carry `hashes.bin` (SHA-256 prefixes of known Linux
  malware samples, about 16 bytes per entry, file in the same signed manifest, so only signed and higher packages are
  loaded). The list is never loaded into memory (a lookup is a binary search with `pread`). It is checked against the data
  the write watcher reads anyway for the YARA scan – no additional file reads. A match is reported as
  `malware_hash` (path, SHA-256, list, family – never file content).
- New: scan of existing files, at most once a day (`malware_at_rest`, `malware_hash`). Web roots and `/tmp`, `/var/tmp`,
  `/dev/shm` are walked at low priority (nice 19, I/O class idle, 25 % of a core) and files that can run (PHP family,
  js, sh, py, pl, ELF) are checked with the YARA rules. Data folders (`data`, `node_modules`, VCS folders) are skipped,
  upload folders only for PHP files; symbolic links, FIFOs, devices, other file systems and network/FUSE mounts are not
  touched. The walk runs in a child process (`tyrosecd atrest-child`, hidden) that loads the extended rule set of the
  package (`rules-ext.*`, if present) and exits afterwards, so the agent's memory does not grow and a failure in the
  rule engine cannot reach the agent. Limits per run: 50 000 files, 2 000 000 entries, 45 minutes; the position is saved
  (`atrest.json`) and continues the next day. Read only, nothing is changed or removed. Switch off with the environment
  variable `TYROSD_ATREST=off` or `yara = false`.
- The hash list of the shipped package is built from Neo23x0/signature-base (DRL 1.1), ESET malware-ioc (BSD-2-Clause) and Cisco Talos IOCs (CC0-1.0): SHA-256 values of Linux, script and platform-neutral entries only, attribution in the package `NOTICE`.
- Rule package: optional files `hashes.bin`, `rules-ext.yar.zst`, `rules-ext.json` (older agents ignore them).

## 0.9.16
- Security: the persistence check no longer follows a symlinked `~/.ssh/authorized_keys` into foreign files for
  anything but key lines. A regular key file is opened with `O_NOFOLLOW`; lines that are not keys are shown with their
  content only for a regular, single-linked file owned by the account or root, otherwise as "unreadable line N". A key
  file that links outside the home directory is reported (`authorized_keys_symlink`, medium). Files over 1 MiB are skipped.
- IP blocking on installations from before 0.5.5: their service unit lacks `CAP_NET_RAW`, which classic iptables
  (iptables-legacy) needs for its raw socket, so every block failed. `tyrosecd actions enable|refresh` (local, as root)
  now adds `CapabilityBoundingSet=CAP_NET_RAW` to the actions drop-in when IP blocking is enabled and the unit has
  exactly that old set; any other capability set is left alone. The failure diagnosis names the cause and the unit view
  reports `caps_missing`, so the control center can show the exact command.
- New check `root_exec_writable` / `root_path_writable`: programs that run as root (root crontab, `/etc/crontab`,
  `/etc/cron.d`, anacron, run-parts folders, systemd services without `User=`, rc.local, init.d) and folders in
  root's PATH that another account can change – the file itself, a parent folder, or a missing program in a folder
  others may write to. High when everyone or a web server account can write (a web shell becomes root at the next
  run, e.g. `php artisan schedule:run` in root's crontab while the app belongs to www-data), otherwise medium.
  Commands that switch the user (`sudo -u`, `runuser -u`, `su user -c`, `setpriv --reuid`, `User=`) are skipped;
  groups without members do not count (old Debian `/usr/local` root:staff). Read only: configuration files and
  `stat`, no process is started, at most 2000 paths and 50 findings; ACLs are not evaluated.
- Inventory: container ports published by Docker (`-p`, compose `ports:`) bypass ufw, firewalld and INPUT rules
  (Docker forwards them via DNAT before the INPUT chain). A public published port the host firewall would block is now
  marked `bypassed` instead of `blocked`; with `userland-proxy: false` (no listener) a listener `docker:<name>` is
  added. Own rules in the DOCKER-USER chain mark it `docker-user` (not rated; `iptables-save` only runs in that case),
  `"iptables": false` in daemon.json and loopback bindings are left alone. Read only from the container configuration.
- Inventory: IPv6 in the firewall view. `firewall.v6_policy` (ufw `IPV6=`, nftables `inet`/`ip6` tables vs. `ip`
  only, `ip6tables-save`, firewalld) and `firewall.ipv6_global` (global addresses from /proc/net/if_inet6, no ULA or
  link-local). A listener on `::` or an IPv6 address is judged by the IPv6 policy as well (dual-stack `::`: the worse
  of both), so "blocked" no longer hides a port that is open over IPv6. Without a global IPv6 address nothing changes
  and no extra tool runs; a missing tool gives `unknown`.
- Self-protection: "service disabled" now accepts an activation link for any target (`*.wants/` or `*.requires/` in
  `/etc`, `/usr/lib` or `/lib/systemd/system`), so a unit installed with `WantedBy=default.target` is no longer reported
  as disabled. The links found are sent as `enabled_via` in the unit view.
- Process starts are now seen when the agent runs in a container with its own PID namespace (for example a systemd
  container started without `--pid=host`). The kernel ignores proc connector subscriptions from such a namespace, and
  the messages that still arrive when another program on the host listens carry host PIDs, which point to a different
  process – or none – in the container's `/proc`. In that case the agent now detects the namespace (`/proc/self/ns/pid`
  is not the initial one) and uses a separate fanotify group with `FAN_OPEN_EXEC` on every file system that can hold
  programs instead (kernel ≥ 5.0, `CAP_SYS_ADMIN`). fanotify reports PIDs in the agent's own namespace. The event comes
  before the exec is done, so a process is taken up once its program or command line has changed from before the exec
  and its arguments are in place (checked at once, then for up to ~33 ms); the recorded command line is the new one.
  Lab measurement: 400 short commands (`id`, `uname`, `sudo -u www-data sh -c 'id; whoami'`), 5 without command line
  (1.2 %; proc connector on the same machine 0.3 %). Exits are noticed by a `/proc` check every 5 s; changes of the user
  (setuid) are not reported in this mode. On a normal host (initial PID namespace) nothing changes: the proc connector
  is used as before.

## 0.9.15
- Exceptions by program name now need the program path. The process name (`comm`) is chosen by whoever starts a
  program (`ln -s /bin/bash /tmp/csf`), and the agent's lists are public. Ransomware exemptions (rsync, tar, restic,
  wp …), routine discovery by monitoring and login-banner programs (including the `check_` prefix and `run-parts`),
  firewall managers, scheduled jobs and the mail-server list of the spam check count only when the program file – or,
  for an interpreter, the script on its command line as recorded at the start – lies in a system folder (`/usr`, `/bin`,
  `/sbin`, `/lib`, `/usr/local`, `/opt`, `/snap`, `/etc/update-motd.d`, `/etc/cron.*`), is owned by root, is not
  writable by group/others and carries that name. wp-cli started through `/usr/bin/env php` is recognised by its script.
- PHP code in application cache folders (`*/var/cache/*`, `*/wp-content/cache/*`) is no longer invisible. The folders
  stay excluded from transmission (frameworks write PHP there all the time), but every PHP write there is checked
  locally and reported only on a finding: strong web-shell patterns or high/critical YARA signatures in the content
  (at most 300 files a minute, the rest is counted), and a program other than the application's own PHP or web server
  writing PHP there as the web server account or under the web server (`cache_code_written`). The periodic check now
  also scans PHP files in `cache` folders (strong patterns only, at most 20,000 per webroot). Real time needs fanotify.
- Backups deleted (T1490): one program deleting 10 or more files in backup folders or repositories (`backup`,
  `backups`, `snapshots`, `dump`, `borg`, `restic`, `vzdump`, UpdraftPlus … or `*backup*` file names) within a minute,
  and backup tools deleting snapshots or repositories (`restic forget`, `borg delete`, `duplicity remove-*`,
  `rdiff-backup --remove-older-than`, `zfs destroy …@…`, `btrfs subvolume delete`, `snapper delete`,
  `timeshift --delete`, `proxmox-backup-client forget|prune`) are reported (`backup_deleted`, high) unless the program
  runs under cron/anacron/run-parts/atd (verified by program path) or in a systemd service that has a timer unit on
  disk (transient timers in /run do not count).
- Disks in use overwritten or formatted (T1561): `dd of=`, `shred`, `wipefs -a`, `blkdiscard`, `mkfs`, `sgdisk --zap-all`
  on a block device that is mounted, used as swap or holds LVM/RAID/dm-crypt (`disk_wipe`, critical). New, unused
  disks being prepared stay quiet.
- SSH logins carry a new field `password` (protocol tag 12, optional): true for `password` and for
  `keyboard-interactive` when sshd's PAM stack has no one-time-code or second-factor module (Google Authenticator,
  OATH, Duo, YubiKey, U2F, privacyIDEA, RADIUS …) – then PAM asks for nothing but the password.
- Docker CLI plugins (`/root/.docker/cli-plugins/docker-*`, `/home/<user>/.docker/cli-plugins/docker-*`) are no longer
  "program in a hidden folder" when the parent's program is `/usr/bin/docker` (by path). Other parents, other hidden
  folders and web-account homes still count.
- Web probing statistics carry the web server's answer per path (B7): status codes and the smallest/largest response
  size, as a third element `{"st": {…}, "b": [min, max]}` that older central servers ignore.
- Unambiguous web attacks are marked (B8): SQL injection with `UNION SELECT`, `EXTRACTVALUE`/`UPDATEXML`, `SLEEP(n)`
  or `WAITFOR DELAY`; download-and-run commands, `${IFS}`, Log4Shell, Shellshock; `/etc/passwd`, `/proc/self/environ`;
  PHP-CGI argument injection. The path gets `"sure": true`, the address a count `"sure"`, and the statistics go out
  within 2 seconds instead of 15, so the central server can block at the first such request. Generic matches (e.g.
  `;id`, `AND 1=1--`, XSS, scanner user agents) are not marked.
- The kernel module check and the USB storage inventory work again. The service hardening (`ProtectKernelModules`)
  hides the module directory from the agent, so both had silently never run ("modules.dep missing", USB driver "none"
  on every server). The module directory is now read through the root of PID 1 (read only); without it, loaded
  modules are still checked by their taint flags (out-of-tree/unsigned). The hardening stays as it is.
- IP blocks: failures are now a health value. The inventory carries `agent.block` (blocks set, failed, refused because
  the list was full, last error and when), so the control center can say "blocking fails on this server" instead of
  showing failed actions one by one. A failing iptables block comes with a diagnosis (iptables variant, kernel table
  module loaded, capabilities, lock file). The agent itself may not load kernel modules; `tyrosecd actions
  enable|refresh` (local, as root) now loads the `ip_tables`/`ip6_tables` modules classic iptables needs when
  `block_ip` is enabled and nftables is not available, and lists them in `/etc/modules-load.d/tyrosecd.conf`.
- Self-protection: the agent notices when it is throttled or switched off without being stopped – cgroup limits
  below the lowest installer values (memory, CPU quota, tasks), the service disabled or masked, drop-ins it did not
  write (also runtime ones under `/run/systemd/…` and `systemctl set-property --runtime`, and global `service.d`
  drop-ins with resource settings) – and when it was frozen (cgroup freezer, SIGSTOP; suspend is not counted).
  Reported once per new finding as `agent_throttled` / `agent_suspended`; the current values are in the inventory
  (`agent.unit`). Reads files only, starts no process.
- Stop report: the agent's own read-only calls (`systemctl show tyrosecd.service …` from the unit check) are never
  named as the one who stopped it. When the stop is part of a shutdown or reboot (shutdown command, scheduled
  shutdown, systemd shutdown job or state "stopping"), the report says `System: shutting down (…)`.
- Throw-away browser profiles (`/tmp/playwright_*`, `/tmp/puppeteer_*`, `/tmp/.org.chromium.*`,
  `~/.cache/ms-playwright`, `~/.cache/puppeteer`) are counted and sent as one summary per kind and hour instead of
  one event per file (a Playwright watchdog caused ~64,000 events in 3 days on one server). Only non-code files, and
  creating/changing only by a browser process not running from a temp folder; code files, other writers, scans and
  program starts from these folders stay fully reported.
- Re-checks after a queue overflow, a restart or the regular interval no longer walk every scan root at full speed.
  The security-relevant roots (`/etc`, cron, system programs and units, `/usr/local`, `/boot`, temp folders, the top
  of home directories and `.ssh`) are checked right away as before; the remaining roots (e.g. `/home`, `/var/www`,
  `/opt`) are checked in the background on one thread, paced to a quarter of a core, after overflows at most once an
  hour, and abort cleanly when the agent stops. Webroots keep their own re-check after an overflow. The first scan
  after installation is unchanged.

## 0.9.14
- The iptables fallback keeps up to 500 IP blocks instead of 200 (nftables stays at 5000), so preventive blocklist
  blocks no longer fill the list and crowd out blocks of real attackers.
- Access logs of web servers outside the standard paths are found. A web server built into its own folder (e.g.
  `<prefix>/bin/httpd` with `<prefix>/conf/httpd.conf` and `<prefix>/logs/`, nginx under `/opt`) used to log to files
  the agent never read, so web attacks on it went unseen without any notice. The agent now looks at running web server
  processes (httpd/apache2, nginx/openresty, lighttpd, caddy, LiteSpeed, h2o): the access logs they hold open (regular
  files only; no deleted files, pipes or sockets; also the dated files of `rotatelogs`/`cronolog`) and their
  configuration (`-f`/`-d`, `-c`/`-p` from the command line, otherwise derived from the program path; `Include`,
  `CustomLog`, `access_log`, `DocumentRoot`/`root`, `ServerName`/`server_name`), so webroots and domains of such servers
  appear in the inventory as for standard installations. Only server main processes started by root count (a process
  any user starts under a server name cannot feed forged log lines); busybox httpd is ignored. The server program is
  never executed. Bounded: at most 16
  servers with 2 workers each, 200 configuration files and 200 logs in total; looked at every 5 minutes, earlier (at
  most every 30 s) when a log disappears.
- New command `tyrosecd weblog add PATH…` / `remove PATH…` / `list` for access logs the agent cannot find by itself
  (stored in the agent configuration as `weblogs`, same safe-open rules as every log, read by the running agent within
  30 seconds). `list` shows the logs read and the web servers seen.
- The inventory reports the web servers seen and the number of access logs read (`web`); the control center shows a
  hint when a web server runs but no access log is read.
- New narrow SQL injection patterns in the path and in query values: column counting `ORDER BY 3-- -` and boolean
  probing `1 AND 1=1--`, both only with an SQL comment (`--`, `#`, `/*`) right after the number; blanks also as `+` or
  `/**/`. A bare `--` never counts. Every 0.9.12/0.9.13 pattern is unchanged.
- No privilege escalation report for the desktop file portal's FUSE helper when the helper had already ended and
  neither its name nor its program was recorded: only when its direct parent is `xdg-document-portal` (root-owned
  program in a system folder) and a root-owned SUID `fusermount`/`fusermount3` is installed.

## 0.9.13
Detection release: better web-attack patterns from the access log, fewer false alarms from rules that are still in
trial mode, and no detection that 0.9.12 had is lost (every 0.9.12 web pattern still runs as a lower bound).
- Web patterns are checked per query value. A parameter separator `&` no longer counts as command chaining, so ordinary
  URLs such as `…&view=article&id=5` or `…&ids[]=…` are no longer reported as command injection. `&` inside a value
  (`%26`) and a raw `&` followed by a command on CGI paths are still detected.
- `+` in query values is decoded as a space before matching (form encoding).
- New narrow patterns, only in query values: path traversal with repeated multi-dot segments or targets such as
  `win.ini`/`system.ini`; sensitive home files with path context (`.ssh/id_*`, `authorized_keys`, shell history,
  `.aws/credentials`); database system catalogs (e.g. PostgreSQL `pg_catalog`) as SQL injection, with an exception for
  database admin tools that answer with 2xx/3xx; `${IFS}` in values.
- New example `weblog_replay` (crate `tyrosd-source-weblog`): replays access logs (plain or gzip) read-only through the
  0.9.12 and the current patterns and prints every difference – used to check real logs before a release.
- Web-user activity reports (`web_user_recon`, `web_user_tamper`) include the program in the de-duplication key, so two
  different programs touching the same file within 10 minutes are both reported.
- Fewer false alarms in trial rules: readers without a recorded program are not learned for `credential_access`, and
  text tools started by cron/run-parts are learned silently (decided by the program file, not the process name);
  `systemctl is-active|status …` is not counted as a search for security software when it is run by a scheduler or a
  monitoring agent or names no security service (interactive or web-started checks are still detected); fusermount is
  treated as a regular SUID helper; `php -l` (lint only) is not script execution (decided by the program path);
  archives written to `/var/backups` outside a web context are not reported as packing secrets; ad-hoc web servers that
  listen on loopback only are not reported; mass deletes inside folders whose name is exactly a cache, session, lock or
  temp folder (or known build output such as `public/bundles`) do not count towards the ransomware signal.
- The agent's own self-update (`tyrosecd.new`, `tyrosecd.prev`) no longer triggers `agent_tampered`; after a restart
  these files only count as the agent's own if they were not changed after the update window opened.

## 0.9.12
Stability release: nothing new is detected or blocked, but the agent keeps working in more failure situations and its
interventions have firm limits. Interventions stay off unless enabled locally (`tyrosecd actions enable`) and switched
on in the control center.
- Internal errors in parsers of untrusted data no longer stop the agent. A panic while scanning a file with YARA,
  checking a file for web-shell code, reading one access-log line or running the compromise check now skips only that
  file, line or report; it is counted and logged. Any other panic still ends the agent as before (systemd starts it
  again) – now with "last words" (thread, location, message) that are reported to the control center at the next
  start (lifecycle `crash`). The release build unwinds on panic instead of aborting; that is what makes the isolation
  possible.
- Sensors restart after errors: the process-start listener (proc connector), the fanotify file watcher, the program-start
  watch, inotify, the decoy watch and the credential-file watch used to end for good on a read error. They now start
  again after 1 s, 2 s, 4 s … at most 60 s, and file monitoring re-checks what changed in the meantime. A sensor that
  makes no progress for 5 minutes is reported as stalled (never killed).
- New heartbeat values for the control center: process starts seen, without readable command line and not evaluated
  because the queue was full, peak memory, isolated panics, sensor restarts and stalled sensors.
- Quarantine limits: at most 500 MB in total, entries are removed after 30 days, and a file is not moved when less
  than 5 % of the disk would stay free. The refusal reason is reported to the control center.
- IP block limits: at most 5000 blocked addresses with nftables (200 with the iptables fallback); further blocks are
  refused with a clear reason, renewing an existing block is always possible. A block is now one `nft` call instead of
  up to nine, and blocks restored after a restart are applied in batches of 500.
- No IP block for addresses that look like a proxy: an address that sent more than 20 % (and at least 200) of the web
  requests of the last hour, with many different paths and user agents and mostly ordinary answers, is not blocked
  (reason "proxy-like source"). Blocking a load balancer, reverse proxy or CDN would take the whole website offline. A
  scanner or brute-force source on a small website stays blockable.
- Held processes are continued automatically after their hold time (default 30 minutes, set per hold by the control
  center, at most 24 hours) unless they were released or killed before – a false alarm never freezes a service for
  good. `held.json` is written atomically. Never held in addition: container runtimes (containerd-shim, runc, crun,
  conmon), virtual machines (qemu), mail servers (Postfix master, Exim, Dovecot), fail2ban and kernel threads.
- Older installations get the current service limits: if the unit still has the exact old defaults of the installer
  (MemoryHigh 128M, MemoryMax 256M, CPUQuota 50 %, TasksMax 64), the agent raises them once to the current values
  (no memory throttle, MemoryMax 384M, CPUQuota 100 %, TasksMax 256) with `systemctl set-property` – no restart. Values
  set by an administrator are kept. Re-running the installer replaces these drop-ins with the full current unit. The
  outdated example unit `packaging/systemd/tyrosecd.service` was removed; `install/install.sh` is the only source.
- Small servers: the memory cap follows the installed RAM – 20 % of RAM, at least 128M, at most 384M (1 GB → 204M,
  2 GB and more → 384M) – both in the installer and when older installations are updated; an existing cap is only
  ever raised, never lowered.

## 0.9.11
- Commands run as the web server account (www-data, apache, nginx, wwwrun, http, lighttpd, caddy) but started outside the
  web server now count like commands started by the web server. Before, the web-shell rules only applied when the web
  server was in the process chain, so an intruder who already had a shell as the web user (stabilised reverse shell,
  `su`/`sudo -u` after finding a password, the web user's cron) went unnoticed. New rules:
  - `web_user_attack` (high): network tools, reverse-shell patterns and `base64 -d` (no exemption for the web user).
  - `web_user_recon` (high): a single strong discovery command – reading `/etc/passwd`/`shadow`/`group`, `id`,
    `whoami`, `getent`, `ip route|addr|neigh`, `ss`/`netstat`, `sudo -l`, permission searches and the like. Two
    different ones within 2 minutes are a critical `recon_burst` as from the web server.
  - `web_user_tamper` (high): secure delete (`shred`, `srm`, `wipe`) and file encryption (`ccrypt`, `openssl enc`,
    `gpg --symmetric`, password-protected zip/7z).
  Package management and the agent itself stay exempt; per-site users of hosting panels are not web server accounts.

## 0.9.10
- Fix: blocks lifted locally (`tyrosecd actions disable block_ip`) are now reported to the control center within
  15 seconds. In 0.9.9 the report was only sent at the next service start, but `actions enable|disable` changes the
  permissions of the running service without a restart – so the report was never sent and the control center kept
  treating these IPs as blocked.

## 0.9.9
- Faster blocking of brute-force series: failed SSH and WordPress logins of one IP are sent at once on the 10th and
  20th attempt of a window (the window keeps running) instead of only when the 5-minute window ends. Unconfirmed
  sources (`auth.log` without journal) are unchanged – they never lead to blocks.
- Web attack attempts in the access log: unambiguous patterns in the request line (SQL injection, cross-site
  scripting, path traversal, command and code injection) and known attack tools in the user agent are counted as
  probing with a marker `[attack:<kind>]`. Only what is in the access log is read – no request bodies, no other
  headers. There is no separate alarm; the control center can block such an IP with the measure "web scanner".
  Checked against 3.4 million real requests: shortened crawler links (`…/.../…`) and broken `data:` URIs do not match.
- Probing statistics are sent early (at most every 15 s) when one IP reaches 50 probing requests or makes an attack
  attempt, instead of only every 10 minutes.
- Blocks lifted locally (`tyrosecd actions disable block_ip`) are reported to the control center at the next start
  (lifecycle `blocks_lifted`), so it no longer treats these IPs as blocked and can block them again on new attacks.
- The EICAR anti-virus test file is recognised with any file extension in web directories (standard form: test string
  at the start, at most 128 bytes, only whitespace after it). Before, it went unnoticed as `.txt`.

## 0.9.8
- Fix (false alarm on RHEL-like systems during kernel updates): dracut's `mkfifo` in its own temporary folder
  (`/var/tmp/dracut.*`) is no longer reported as a suspicious command. Its subshell is often gone before the start is
  evaluated, so the package-manager chain could not be verified. Only the plain command in that folder with dracut in
  the chain is exempt; FIFO-based reverse shells still match the other patterns.
- Fix (false alarm on RHEL-like systems): a full `dnf upgrade` replaces python3 and bash while dnf and dracut are
  still running, so their program files show as deleted. Such a process now still counts as verified package
  management if the file now at that path is a trusted system file and the running one is root-owned and not
  writable by others. Before, the initramfs build during a kernel update was reported as a suspicious `mkfifo`.
- Fix: stopping or killing a logging or security service is reported once per kind *and service* within 10 minutes.
  Before, stopping rsyslog hid stopping the firewall (`systemctl stop ufw`) a minute later.
- The rsyslog journal cursor (`/var/lib/rsyslog`) is ignored like other state folders: it is rewritten for every
  forwarded batch and could throttle the folder under load.
- Fix (false alarms after package installations): when a directory was throttled because of very many changes per
  minute (or the event queue spilled), the re-check afterwards scanned the whole directory tree. Directories outside
  the scan roots (e.g. `/usr/lib/x86_64-linux-gnu`) were never part of the baseline, so every pre-existing library
  was reported as a new file – up to 2000 alarms after a single `apt install`. The re-check now only covers the
  throttled directory level itself; unknown files that have not changed since before the throttled period (ctime and
  mtime older than its start minus 2 minutes, unchanged while being read) are recorded silently, exactly as the first
  scan would have done. Known files are still compared by hash, and every file written or replaced during the
  throttled period is still checked and reported as before. Inside the scan roots (complete baseline) and in the full
  re-scan after a queue overflow, every unknown file is still reported.
- Versioned shared libraries (`libx.so.1`, `libx.so.1.2.3`) count as code: they are always processed in real time,
  also in a throttled directory, so the writing process stays attached to the event.
- Detection by behaviour instead of command text:
  - Fix: a security log that was emptied and later deleted (or tampered with twice) is reported every time – before,
    the second event within 6 hours was swallowed. Only lasting states (hidden process, mount over /proc) are still
    reported once per 6 hours.
  - Shell history switched off or wiped, however it is done: `history -c`, `unset HISTFILE`, `HISTFILE=/dev/null`,
    `HISTSIZE=0`, `set +o history`, truncating redirects, links to /dev/null, shred/truncate (medium); a history file
    emptied down to one or two bytes or shrunk from a real history to almost nothing (medium). History files are
    watched by size and hash only – their content is never read or sent (hard limit).
  - Shell traps with any signal (INT, HUP, USR1, TERM, RETURN …), with a stricter check of the action: only detached
    starts, network tools, decoded or inline code and programs run from temporary folders count – cleanup traps in
    scripts stay silent.
  - Logging configuration (journald, rsyslog, syslog-ng, auditd) changed outside the package manager (medium); an
    active line that switches logging off, such as `Storage=none` or `*.* stop` (high). Killing a logging or security
    daemon by name (`killall`, `pkill`, `kill $(pidof …)`) and vacuuming the journal to nothing are reported as
    switching off protection; reload signals (HUP/USR1 from logrotate) are not – this also ends a false alarm on
    `systemctl kill -s HUP rsyslog.service`.
  - `systemd-run` with a timer option (medium; shell one-liner, temporary folder or network tool as payload: high);
    Podman health checks are exempt. systemd user units in `~/.local/share/systemd/user` and `/etc/systemd/user`,
    `.path`/`.socket` units, drop-ins and enable links (high/medium).
  - `LD_PRELOAD`/`LD_AUDIT` pointing at a library in a temporary, home, web or hidden folder (or a file not owned by
    root) when a program starts (high). Only these two variables are taken from the environment at the start.
  - Python startup hooks: `sitecustomize.py`/`usercustomize.py` in a module folder (medium; with code that starts
    programs, opens connections or decodes a payload: high), `.pth` files whose import lines do that (high). Ordinary
    path files of editable installs, setuptools and namespace packages stay silent.
  - The sudo rules (`/etc/sudoers`, `/etc/sudoers.d/*`) join the credential file read watch (medium, learned per
    program like the other classes).
  - Recursive searches for passwords, keys or tokens over whole top-level folders (`grep -ri password /`, `rg secret
    ~`) count as credential hunting; searching inside one application's folder does not.
  - Discovery: more command variants (`ip neighbour`, `localectl`, DMI fields, release files, `/etc/mtab`, init
    scripts, kernel module listings); VM/sandbox and privilege checks count twice towards the unchanged threshold.

## 0.9.7
- Process starts: the command line is read first (it disappears first when a short-lived process ends), and
  receiving process starts and evaluating them now run in separate threads – under load, later starts no longer wait
  until their command line is gone. Every 10 minutes the log shows how many starts were seen, how many had no
  readable command line and how many could not be evaluated.
- Effects instead of commands (short commands end before their command line can be read, their effect stays):
  - audit rules deleted or auditing switched off
  - firewall rule set flushed (confirmed in two rounds, so a firewall manager rebuilding its rules is not reported)
  - a security or logging service (auditd, rsyslog, fail2ban, firewalld, crowdsec …) stopped and staying stopped
  - kernel modules are checked every 5 seconds instead of every 30 (a module loaded and removed within seconds was
    missed)
  - a security log overwritten in place with zero bytes
- Script interpreter one-liners that download and run code (`python -c` with requests/urllib and `os.system`,
  perl/ruby/php equivalents).
- Secret files packed into an archive now also include login records and mail (`wtmp`, `btmp`, `auth.log`, `secure`,
  mail spools); searching for databases by their file signature is reported as credential hunting.
- USB storage (usb2shell, CVE-2026-98232): a newly connected USB mass storage device (physical, passed through to a
  VM or emulated) is reported; the inventory reports whether the USB storage drivers are available, loaded or blocked
  in modprobe.d – the central server suggests blocking them as a task while a matching kernel flaw is open. The agent
  changes nothing by itself.

## 0.9.6
- Fix (RHEL, Rocky, Alma, Fedora): `dnf`/`yum` were not recognised as a verified package manager when started from
  a login shell – the distribution's exported `which` shell function counted as an unsafe environment, and `dnf` is a
  symlink to `dnf-3`; package updates could be reported as changed system files. Only exactly the distribution's
  `which` definition is accepted (with or without quotes around `$@`); any other exported function still makes a
  process untrusted.
- Fix (openSUSE): zypper renames its main thread to `Zypp-main`; it is now recognised as zypper (the program file must
  still be the real, root-owned zypper), so its `rpm` runs count as package updates.
- Fix: Docker's `runc` re-executing itself from a sealed memory copy (`memfd:runc_cloned`, its protection against
  CVE-2019-5736) is no longer reported as a program running only from memory – only with runc/containerd-shim as the
  parent.
- Stable under load (load test: kernel headers + build tools + one million files created and deleted + journald
  stopped – agent peak 90 MB, no throttling, no restart):
  - the event backlog is bounded: beyond 20 000 pending paths, changes outside critical paths are remembered per
    folder and re-scanned shortly after; configuration, accounts and keys, persistence, temporary folders and
    code/scripts are always handled individually; the ransomware watch still sees every event right away
  - files installed by a verified package manager are sent as one summary per folder instead of one message per
    file (the hashes are still updated); critical and persistence paths stay individual events
  - after a backlog or a re-scan, files changed while a verified package manager was running count as a package
    update (compared via the file's change time) – freshly installed programs were reported as modified before
  - full re-scan after a queue overflow at most every 5 minutes, measured from the end of the previous scan
  - smaller path cache and fanotify queue; bounded detection memory
- External helpers (`iptables-save`, `nft`, `ss`, `systemctl`, `rpm`, `dpkg-query`) run with a time and size limit
  and are read while they run – a hanging helper can no longer block a thread for good.
- The login watch restarts `journalctl` when it ends (killed, out of memory, journald restarted) and continues after
  the last cursor without a gap; in poll mode an invalid cursor no longer leaves it blind.

## 0.9.5
- Behaviour patterns at process start (results of an Atomic Red Team purple-team test). All of them are raised to
  critical when the web server is an ancestor; package management and the agent itself are exempt:
  - script run by an interpreter from `/tmp`, `/var/tmp` or `/dev/shm` (`sh /tmp/x.png`) – the execution guard only
    sees programs, not scripts; installer and automation work folders (apt, Ansible, Vagrant, cloud-init) are exempt
  - logging or protection switched off: audit rules deleted (`auditctl -D`), auditd/journald/rsyslog/firewall/fail2ban
    stopped, `ufw disable`, flushing all (or the built-in) firewall chains, `setenforce 0`; firewall managers flushing
    their own chains (ufw, fail2ban, firewalld, Docker) are not reported, and each kind is reported once per 10 minutes
  - another process's memory read via `/proc/<pid>/mem`
  - credential hunting: cloud metadata credentials, searching for key and credential files
  - discovery of installed security software (two or more products in one grep/ps command)
  - upload to file-drop, paste or chat-webhook services; ad-hoc web servers (`python -m http.server`, `php -S`);
    access to browser credential databases
  - faked file times (`touch` with a date before 2015 or a system file as reference)
  - secret files packed into an archive (`/etc/shadow`, SSH keys, shell history, cloud credentials, `wp-config.php`)
  - shell `trap` running a payload on exit or before every command
  - burst of discovery commands: six different ones within two minutes in one session (two when the web server is an
    ancestor); login banners, monitoring agents and configuration management are exempt
- Tunnel tools: `tor`, `devtunnel`, `gost` and `code tunnel` are reported like the existing tunnel tools.
- Failed SSH logins from the server itself (localhost) are sent after 30 seconds instead of five minutes.
- Fix: stopping `systemd-journald` (the agent's log output) made the agent abort on its next log line and restart; a
  failed log write is now ignored. With journald masked this could have kept the agent in a restart loop.
- Fix: a container layer folder with a non-ASCII name (e.g. under `/var/lib/docker/overlay2/`) made the agent abort on
  every file event below it.
- Detections are queued before they are logged, so a failing log write can never cost a detection.
- At most 4 threads for the integrity scan (on hosts with many cores the scan pool could exceed the unit's task limit).
- systemd unit (new installs and `install.sh` re-runs): restart always and never give up (`Restart=always`,
  `StartLimitIntervalSec=0`), hard memory cap 384 MB instead of the soft cap of 128 MB that could throttle the agent
  into a standstill under a large backlog, CPU quota 100 % (priority stays low via `CPUWeight`/`Nice`), up to 256 tasks,
  `MALLOC_ARENA_MAX=2`.

## 0.9.4
- "Last words": when the agent is stopped, the stop report names who did it – the sender of the signal, or for
  `systemctl stop` the matching command from the process memory – with user, process chain and SSH client address.
- Ransomware detection: also mass deletion (wiper) – 200 or more files deleted by one program within 60 seconds,
  outside caches, build output, sessions, temporary and backup folders. The detection now also sees deletions.
- Web log: a newly created archive or database dump (`.zip`, `.tar.*`, `.sql*`, `.7z` …) downloaded through the website
  (1 MB or more served) is reported as critical.
- Lateral movement: a new outgoing SSH or database/cache connection (22, 3306, 5432, 6379, 27017, 9200, 11211, 5984) to
  another host from a process outside an admin's SSH session is reported; wanted targets are learned silently during
  the first 7 days (`/var/lib/tyrosecd/lateral.txt`).
- An AppImage unmounting itself on exit (`fusermount -u … /tmp/.mount_*`, e.g. Collabora Office) is no longer reported
  as a suspicious command.
- Privilege escalation: no longer reported for the `sudo` part of a shell pipeline (`… | sudo -S …`) that already
  ended, and for D-Bus service activation when the parent `dbus-daemon` is no longer visible (previous user is the
  D-Bus system user, program is a root-owned system program).

## 0.9.3
- Ransomware detection (read only): a process that, within 60 seconds, renames 30 or more files by appending the
  same new extension (`a.jpg` → `a.jpg.lockd`), creates the same note file (`HOW_TO_DECRYPT.txt` & co.) in 8 or more
  folders, or overwrites 50 or more existing text files (code, HTML, CSV …) with near-random content is reported as
  critical. Helpers a script starts once per file (`mv`, `openssl`, `gpg` …) count for the calling program. Archiving,
  sync, backup and package tools are exempt; rsync temp files, rotation and backup suffixes do not count. The
  detection sees every file event before the throttle for busy directories, so flooding a folder first does not hide
  it. Note names: a keyword (restore, recover, decrypt, readme, instruction …) with any extension that is not code –
  e.g. `Restore-My-Files.txt`, `RECOVER-<ext>-FILES.txt`, `#README.lilocked`; a plain `readme.txt` does not count. Holding
  the process is an optional measure in the central server (off by default, needs the local key `procs`).
- Self-hosted build runners (GitHub Actions `Runner.Listener`/`Runner.Worker`, `actions-runner`) are reported; one
  named `SHA1HULUD` (npm worm backdoor) as critical.
- Credential files: also access-token files of developer tools in the home folders of root and the users in `/home`
  (`.npmrc`, `.aws/credentials`, `.git-credentials`, `.docker/config.json`, `.config/gh/hosts.yml`). A file class
  added by an update has its own 7-day learning phase.
- Compromise check: SysV shared-memory segments of 64 KB or more owned by the user of the web server or PHP are
  reported (self-healing web malware keeps a copy of itself there).
- Privilege escalation: the desktop file portal (`xdg-document-portal` running its SUID helper `fusermount3`) is no
  longer reported.
- Default policy: PHP session files (`sess_*`) and Solr index data are no longer monitored; PHP files there still are.

## 0.9.2
- Reading logins from the systemd journal: if `journalctl -f` uses more than 10 % of a CPU core for 5 minutes, the
  agent stops it and reads the journal every 30 seconds from the last position instead. Old systemd versions with a
  large journal (seen: openSUSE Leap 15.0, systemd 234, 4 GB) spent up to 40 % of a core on following it.
- Privilege escalation: a root-owned system program started as root by D-Bus service activation (dbus-daemon and
  its SUID launch helper, e.g. snapperd on openSUSE) is no longer reported.

## 0.9.1
- Agents on 0.7.x reach this version through 0.8.0, which was published only as an update bridge (agents update at
  most one minor version at a time). 0.8.0 is not a separate release and has no tag.
- WordPress logins: a `POST /wp-login.php` answered with a short redirect now counts as successful only once the same
  IP loads `/wp-admin` within two minutes. Otherwise it is a failed attempt (redirect plugins on sites without
  WordPress answer the login form the same way).
- Malicious code in temporary folders: files in dependency trees and build output (`node_modules`, `vendor`, `.next`,
  `dist`, `build`) outside the web roots are no longer reported as web shells (YARA still scans them). Hits in `/tmp`
  are rated high instead of critical, as the web server cannot run them there.
- Less noise from runtime files: application logs (`*.log`, text logs in `log/` and `logs/` folders, `access_log`,
  `error_log`), MySQL/MariaDB data directories outside `/var/lib` and Nextcloud app data (`data/appdata_*`) are no
  longer reported change by change. Code files in Nextcloud app data stay monitored.
- Large files (over 64 MB) are re-hashed at most once per hour; in between only metadata is reported. On one server
  the agent hashed growing logs of up to 1.3 GB thousands of times a day and used half a CPU core.

## 0.9.0
- SSH approval by phone (local only: `sudo tyrosecd ssh-approval enable`, never from the central server).
  - New SSH logins are admitted only after a paired phone confirmed them, before the session starts. This uses the
    PAM account phase (`pam_exec`), which also runs for key logins.
  - The phone signs its decision with a key in its hardware keystore (EC P-256). The agent verifies the signature
    against the phones confirmed locally (`sudo tyrosecd devices add <code>`), so the central server cannot approve a
    login.
  - Exceptions without asking: users and source networks, set locally (`ssh-approval allow-user|allow-net`) and in
    the central server.
  - If the agent does not answer, the login is admitted and logged. In safe mode (central server unreachable for
    10 minutes) approval is off. Before that, a login that cannot be confirmed within 55 s is rejected.
  - Without an approved test login within 5 minutes of enabling, the PAM change is undone automatically.
  - Console, `su` and `sudo` are not affected.
- `sudo tyrosecd commands`: overview of every command on the server, each with how to undo it.
  `ssh-approval remove-user|remove-net` remove an exception again.
- Hardening from a lab test of all measures (every point was reproduced and re-tested on a test server):
  - Lockout protection: an IP is never blocked if it has a logged-in SSH session, a successful login in the last
    30 days (wtmp, auth.log/secure – also logins without a terminal), is a local SSH-approval exception, or is a DNS
    resolver (the server's own or a well-known public one). Connections still in the login phase do not count, so
    active brute-forcers are blocked.
  - Isolation keeps the admin addresses known on the server reachable (open SSH sessions, successful logins), so an
    admin working only via SSH is not cut off. One expiry timer per isolation; older ones are stopped.
  - `actions disable KIND` lifts what is still active of that kind (IP blocks, isolation, held processes); after a
    restart nothing of a disabled kind is restored.
  - Execution guard: upload folders below a shared webroot (`/var/www/<site>/…`) are watched as well. An internal
    watchdog ends the agent if the guard's event loop stalls for 20 s – the kernel then releases waiting program
    starts and systemd restarts the agent.
  - Freezing processes of other users (e.g. `www-data`) needs `CAP_KILL`, which the drop-in now grants with the local
    key `procs`; a hold that froze nothing is reported as an error.
  - Hardening of upload folders (.htaccess) checks its effect: a non-existent PHP name in the uploads must answer 403
    afterwards, otherwise the change is rolled back (nginx in front, `AllowOverride None`).
  - `pam-check` decides "approval off", local exceptions and local safe mode itself, so a hanging agent no longer
    delays excepted logins.
  - Detection: disguised kernel threads are recognised by argv0 only; processes hidden by a bind mount over
    `/proc/<pid>` are found via `/proc/1/mountinfo`.

## 0.8.0
- Safe mode: if the central server has not answered for `safe_after_min` minutes (default 10, 5–60), or an admin
  switches it on locally (`sudo tyrosecd safe-mode on|off|status`), every active rule is switched off: the
  execution guard is lifted, held processes continue, isolation and IP blocks are lifted, and new interventions are
  refused. The change is logged (`safe-mode.log`) and reported once the central server is reachable again.
  Afterwards, IP blocks and the execution guard apply again. Isolations and holds are not restored automatically.
- Execution guard (local key `exec_guard`): the kernel asks before a program is started from `/tmp`, `/var/tmp`,
  `/dev/shm` or an upload folder (`FAN_OPEN_EXEC_PERM`, kernel ≥ 5.0). Only these folders are marked, never system
  folders.
  - Trial mode by default: the start is allowed first, then reported if it would have been blocked.
  - Blocking requires both the local key and the central policy.
  - Exempt: verified package management, admins in an SSH session, AppImages, the agent.
  - If the agent exits, the kernel releases every waiting start.
- Hold processes (local key `procs`): actions `proc_hold` / `proc_release` / `proc_kill`.
  - The process and its children are frozen with `SIGSTOP` via pidfd. Before that, the agent checks that the PID
    still belongs to the reported program.
  - Never held: PID 1, the agent, sshd, systemd, package management, master processes of services.
  - Safe mode continues all held processes.
- Isolate the server (local key `isolate`), independent of the hoster, with its own nftables table.
  - Level 1 blocks new outbound connections; the website stays reachable.
  - Level 2 also allows inbound traffic only from admin IPs.
  - Always allowed: the central server, DNS resolvers, package sources, admin IPs.
  - Expiry (1 h – 3 days) enforced by the agent and a systemd timer. Restored after a restart while valid.
  - If the table is removed on the server, this is reported as critical and the table is set again.
- Fast channel: the agent keeps a request to the central server open (`/v1/wait`, up to 25 s); as soon as an
  action is waiting the central server answers and the agent fetches it at once (instead of within 20 s). Older
  central servers without the endpoint: plain heartbeat as before.
- `tyrosecd actions enable` without a list still enables only restore, quarantine, block_ip and decoy. Hardening,
  the execution guard, holding processes and isolation must be named explicitly.

## 0.7.1
- Software inventory for vulnerability matching:
  - WordPress and lockfiles are now also found in the webroots from the web server configuration and in the
    application roots (e.g. `composer.lock` one level above `public/`). Before, only the default webroots were
    searched, and the Composer/npm dependencies of applications under other paths were missing.
  - Development dependencies (`packages-dev`, npm `"dev": true`) are left out. At most 40 000 entries are sent;
    system packages always come first.
  - Running programs that do not come from the package manager are reported with product and version, e.g.
    self-compiled Apache/PHP/MySQL, Node.js via nvm, and snaps. The version is read from the string compiled into
    the program, the install path or the snap metadata. The agent never executes these programs.
  - Go programs report their Go version and modules from the build information in the binary.
  - New sources: pip packages (in `/usr/local` and virtual environments), `Gemfile.lock`, `Cargo.lock`, and
    lockfiles of applications in `/opt`, `/srv` and `/home`.

## 0.7.0
- Privilege escalation: a process that ran as a normal user (e.g. the web server user) and becomes root without a
  regular SUID program (sudo, su …) is reported – both from the kernel's user change report (setuid & co.) and when
  a non-root process starts a root program (exploit → root shell). Package management and the agent are exempt.
- Tunnel and remote-access tools (GSocket/gs-netcat, chisel, frp, ngrok, cloudflared tunnel, rathole, socat
  listeners with a program) and programs that disguise themselves as kernel threads are reported – at start and,
  for running processes with connections, in the periodic sweep.
- Programs running only from memory (memfd) are named as such.
- Web log: a POST to `wp-login.php` answered with a redirect that carries a rendered page (more than 512 bytes) is never
  counted as a successful WordPress login – sites without WordPress that redirect every unknown address were
  reported as successful logins right after an agent restart.
- Traces and hiding (checked every 30 seconds, read only):
  - security logs (auth.log, secure, syslog, messages, wtmp, btmp, lastlog, faillog, audit.log) that are deleted,
    emptied, shortened or replaced by a smaller file without a log rotation (a new or renewed rotated sibling such
    as `auth.log.1` counts as rotation);
  - processes hidden by a mount over `/proc/<pid>`, and processes the kernel reported that still exist but are
    missing from the `/proc` listing (userland rootkits) – confirmed in two rounds;
  - kernel taint flags for out-of-tree or unsigned modules newly set, and loaded kernel modules that are not part of
    the running kernel's module tree (also those loaded before the agent started; skipped if the tree is missing).
- Web log: risky backend actions are reported – new users/admin access (WordPress incl. REST API, Shopware Admin
  API, Magento admin users and integrations, Nextcloud users/groups), code uploaded or edited (plugin/theme ZIP,
  built-in file editor, Shopware extension upload), extensions/apps enabled, and saved Magento design configuration
  (HTML head/footer, a typical spot for card skimmers). Recognised from method, path and status only – no request
  bodies. Rated critical when the same IP had five or more failed logins in the hour before.
- Credential files: reading `/etc/shadow`, `/etc/gshadow` or private SSH keys (`~/.ssh/id_*` of root and the users
  in `/home`) by a program that never did so on this server is reported once. Plain open notifications (never a
  permission request – logins never wait for the agent); login, sudo, cron, SSH tools, backups and verified package
  management are exempt; the programs seen during the first 7 days are learned silently.
- Compromise check: running Docker containers that are privileged (or have SYS_ADMIN/SYS_MODULE/ALL), that have the
  Docker socket mounted, or that have a host system folder (/, /etc, /root, /boot, /usr) mounted writable – read
  from the container configuration only.
- Compromise check, hardening findings with a ready-made snippet (read only, nothing is changed): WordPress file
  editor enabled (`DISALLOW_FILE_EDIT`), PHP execution not blocked in `wp-content/uploads` (Apache `.htaccess` or
  nginx/Apache rule), Magento admin at `/admin`, Laravel `.env` inside the public folder, Nextcloud `config.php`
  readable by all users, and for the web PHP (FPM/Apache module): `display_errors`, `expose_php` and functions that
  start programs.
- Optional hardening on request (action kind `harden`, never enabled by default and **not** part of
  `tyrosecd actions enable` without a list – it must be named: `sudo tyrosecd actions enable harden`): fixed recipes
  only (`wp_disallow_file_edit` adds one line to `wp-config.php`, `wp_uploads_noexec` adds a marked block to
  `wp-content/uploads/.htaccess`), inside the web roots only. The agent builds the change itself, backs up the
  original, writes via descriptors, then checks (`php -l`, home page, an uploaded image) and restores the original
  immediately if a check fails or no check is possible. Undo restores the backup if the file was not changed since.

## 0.6.0
- Process memory: the agent now also follows process forks and exits via the proc connector and reads name, program,
  command line and user immediately when a program starts. Exited processes stay known for 120 seconds, so file
  events and detections of short-lived processes (e.g. a shell started by a web shell that exits within milliseconds)
  keep their process and parent chain. Read only – no kernel extensions, no eBPF.
- File events whose process was unknown when they were read (bursts of short-lived processes, e.g. `cp` while an
  initramfs is built) look into the process memory again when they are processed.
- Program starts of processes that have already exited are evaluated with the remembered values (marked in the
  detail); package management and the agent itself are recognised via the nearest ancestor that still runs.
- Lost kernel messages (sequence gaps, receive buffer overflow) are counted and followed by a resync of the running
  processes; larger receive buffer. The heartbeat reports whether the process memory is active, how many kernel
  messages were lost and how many exited processes were attributed from memory.

## 0.5.15
- Real-time protection trial run: program starts by verified package management (e.g. `dpkg-preconfigure`
  running `tzdata.config` from /tmp during unattended upgrades) carry the package marker and are no longer
  counted as would-be blocks.

## 0.5.14
- Compromise check: the `FilesMan` web shell signature only matches as a whole word – Next.js bundles contain
  `serverFilesManifest` and were reported as malicious code.
- Web log: known scanner paths (`.env`, `phpinfo.php`, `wp-config.php.save` …) now count as probes even when the site answers with a redirect (3xx) – sites that redirect every unknown URL hid such scans.
- Compromise check: `preg_replace` with the `/e` modifier counts as a strong web shell indicator only together with
  request input or decoding nearby (`$_GET`, `$_POST`, `base64_decode` …); legacy code with a fixed replacement
  (the modifier has no effect since PHP 7) is no longer reported on its own.
- Compromise check: card-skimmer patterns inside a Nextcloud installation (minified app bundles, no checkout) are
  reported as information only; web shell patterns there still count.

## 0.5.13

- Compromise check: a WordPress core file whose checksum differs only because of CRLF/LF line-ending conversion
  (FTP ASCII mode, git autocrlf) is reported as information only; the original is fetched read-only from
  core.svn.wordpress.org (at most 40 files per installation, 4 MB each).
- Compromise check: kernel usermode helpers (e.g. `bpfilter_umh`, program shown as `/ (deleted)`, parent kthreadd)
  are no longer reported as a process whose program file was deleted.

## 0.5.12

- Compromise check: a JavaScript/PHP file that matches a suspicious pattern but is listed with exactly its SHA-512
  in Nextcloud's signature list (`appinfo/signature.json`, `core/signature.json`) is reported as information only
  (original Nextcloud bundles).

## 0.5.11

- The daily compromise check uses the same web roots as the inventory (taken from the web server configuration),
  so applications outside the standard folders are checked too (hardening, Composer, WordPress themes).
- The official tyrosec installer (`curl https://get.tyrosec.com/install.sh | sh`) is no longer reported as a
  suspicious command – only if the command line fetches nothing but get.tyrosec.com and contains nothing else
  suspicious.

## 0.5.10

- App detection in the web roots (also the folder above a `public`/`pub`/`web`/`htdocs` docroot): WordPress,
  WooCommerce, Magento 2, Shopware 6 and 5, PrestaShop, JTL-Shop, Laravel, Symfony, TYPO3, Contao, Joomla, Drupal,
  Nextcloud, Next.js and Nuxt with version, their media/upload and cache folders and their plugins, modules and themes
  (WordPress plugins/themes, Magento `app/code`, Shopware `custom/plugins`, PrestaShop `modules`). New inventory field
  `apps`; shops are derived from the same detection. Bounded walks, symbolic links are not followed.
- Compromise check, per detected app (read only):
  - `app_debug_mode` (high): debug/developer mode in production (Laravel `APP_DEBUG`, also a cached configuration;
    Symfony/Shopware/Contao `APP_ENV=dev` from `.env`/`.env.local`/`.env.local.php`; Magento `MAGE_MODE` developer;
    WordPress `WP_DEBUG` without `WP_DEBUG_DISPLAY` false; Joomla and Nextcloud `debug`).
  - `app_install_tool` (high): TYPO3 `ENABLE_INSTALL_TOOL`, Joomla `installation/`, PrestaShop/JTL-Shop `install/`,
    leftover Shopware installers.
  - `app_config_writable` (medium): configuration file writable by all users.
  - `vendor_changed_after_install` (medium): code files under `vendor/` newer than `composer.lock` or
    `vendor/composer/installed.json` plus one hour (at most 50,000 entries walked, up to 20 paths listed).
  - `composer_autoload_foreign` (high): the Composer autoloader loads files that belong neither to an installed package
    nor to the project's autoload configuration, or contains code Composer does not generate.
- Check report: SHA-256 of all files of the installed Composer packages (field `composer`) and of the WordPress themes
  (field `wp_themes`) for the comparison with the original packages – only when the lock file, `installed.json` or the
  theme versions changed since the last report, otherwise at most every 7 days (limits: 100,000 package files, 30,000
  theme files, files over 5 MiB by size only).
- Detection `deploy_activity` (info): deploy or update command (composer install/update, bin/magento setup:upgrade …,
  artisan migrate/optimize, bin/console system:update/plugin:update/cache:clear, wp core/plugin/theme update,
  dep deploy, git pull/checkout/reset) started inside a detected app root.
- Rollout templates in `deploy/`: a cloud-init file (`deploy/cloud-init.yaml`) and an idempotent Ansible role
  (`deploy/ansible/roles/tyrosecd`, example playbook `deploy/ansible/site.yml`). Both use the official installer and
  pass the enrolment token only as a root-only file that is removed afterwards.

## 0.5.9

- Compromise check: a hidden directory in a temporary folder that is empty, or that is the temporary profile of a
  headless browser (Chromium, Chrome, Firefox) owned by a regular user without any program inside, is reported as
  information only instead of a finding of medium severity. Hidden directories containing programs stay findings.

## 0.5.8

- Hardening after external security reviews:
  - Web server logs are only opened as regular files and non-blocking; in directories writable by users other than
    root, a symbolic link as the log file is not followed.
  - Malware-rule (YARA) checks never follow a symbolic link.
  - Quarantine first moves the file name atomically to a random name in the same directory and only then verifies what
    is removed.
- Source code, comments, documentation and program messages in English.
- Documentation states the update signature check precisely (agent: Ed25519 with key epochs; installer: Ed25519, or
  P-256 on systems with an older openssl).

## 0.5.7

- Source code published for the first time; pinned build environment (`build/`) and rebuild instructions.
- Binaries no longer contain paths of the build environment (reproducible build).

## 0.5.6

- Re-check of web roots after an event-queue overflow runs in stages (at most 45 s at a time); overflows right after
  start-up do not trigger a re-check.
- Short-lived, empty temporary files (e.g. from `mktemp`) are no longer reported individually.

## 0.5.5

- Domain names for targets of regular outbound connections (beaconing) from DNS responses (read-only; new systemd
  permissions `AF_PACKET`, `CAP_NET_RAW`).
- Website logins: a generic redirect (302) for every request no longer counts as a successful login.
- Compromise check: package verification is skipped while the package manager is running.
- Installer: on upgrade, downloads go to the agent's own data directory; the systemd unit is only written when changed.

## 0.5.4

- Build output (e.g. Next.js `.next/`) is summarised per build; browser and compile caches in `/tmp` are ignored.

## 0.5.3

- Fewer events per write (only completely written files), larger kernel queue, re-check of web roots after an overflow.

## 0.5.2

- Sampling of outbound connections to detect regular contacts (beaconing).
