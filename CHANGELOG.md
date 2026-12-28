# Changelog

Each version listed here corresponds exactly to the Git tag `v<version>` and to the signed binary under
`https://get.tyrosec.com/releases/<version>/` (rebuild: [VERIFY.md](VERIFY.md)).

## 0.9.22
False-alarm fixes; no detection became weaker for real attacks. No new message and no new setting: every new field is additive text, an older central server or an older agent keeps the old behaviour (nothing is relaxed without the new evidence).
- `recon_burst` (web context): harmless system queries (`uname`, `lsb_release`, `hostname`, `lscpu`, `lsblk`, `timedatectl`, OS/kernel/CPU files, ...) no longer
  report on their own. A report needs at least one other discovery verb (`id`, `whoami`, `/etc/passwd`, `/etc/shadow`, network listings, `find -perm`, ...)
  plus one more different verb; `id; uname -a` from a web server chain is still critical. Outside the web context the rule is unchanged.
- `odd_exe`: programs that `go run` / `go test` start from `/tmp/go-build<n>/b001/exe/<name>` (or `<pkg>.test`) are no longer reported, but only when the
  direct parent is the Go tool from a system path (program named `go`, root-owned, not writable by others; in a container a known Go install path below a
  container runtime). The same name started by any other process is still reported.
- `webshell_written`: outside the web folders (download or page in /tmp, container overlay /tmp) the checkout-skimmer pattern alone (`skimmer_form_harvest`) is
  `medium` instead of `high`. Any other pattern (PHP tag patterns, eval/decoders, exec of request input, known shells, other skimmer rules) and shop-like
  paths stay `high`; files in web folders stay `critical`.
- Fewer repeated hints: the catch-all hint of `web_sensitive_file_served` ("Application answers every address with HTTP 200 (catch-all)") is sent once per website and day instead of once per hour. The detection itself is unchanged: it still works from the log alone (no request of the agent), and a real file of another size on the same website is still reported as before.
- Test data of the redaction (core, detect, tls) now uses clearly invented placeholder values (`fakefake...`) instead of values that look like real credentials, so public secret scanners stay quiet. The redaction rules are unchanged.
- Docker/Podman image layers (F4): a file event below `/var/lib/docker/overlay2/<id>/diff/` or `/var/lib/containers/storage/overlay/<id>/diff/` carries the note `layer_new` when the layer
  directory itself was created less than 30 minutes ago (birth time of the directory, one `statx`; a container's writable layer - `<id>-init` next to it or a `merged` folder - never counts).
  The central server then reports `container_layer_new` (info, once per layer and hour) instead of a critical `binary_changed` for an image pull or rebuild, but only when the writer is unknown or a container tool (`dockerd`, `podman`, ...) whose program file lies in a system folder. A change in an existing layer, a path
  that only looks similar, any other container type, an unknown birth time and an older agent stay critical.
- Stop report (F3): a new line `Trusted chain: systemctl <- needrestart <- unattended-upgr` names the parents of the stopping process with names vouched for by the program file (`?name` = not a
  system program of that name; forged names never count). The central server lowers an agent restart by `needrestart` under a package manager to info only with this line, package activity (events marked `pkg`)
  in the 30 minutes before, a root `systemctl restart` and the agent running again within 60 seconds; otherwise it stays medium as before.
- Central server side (F2, needs the central server to be updated, no agent change): a change of a resource drop-in `tyrosecd.service.d/*.conf` from an SSH session is no longer critical when the content only sets
  resource limits above a safe floor (MemoryMax >= 128M, CPUQuota >= 50 %, TasksMax >= 64, ...): info for a source that logged in before, medium for a new source; protection-relevant content or an unclear chain stays critical.

- Verification note: the placeholder values of the redaction tests that imitate payment-provider keys (`sk_live_…`, `rk_live_…`) were shortened
  from 24 to 20 characters in this published source (the redaction recognises them from 16 characters) so that public secret scanners do not take the
  invented values for real keys. The released binary was built before this change, so the two test-data files (`crates/core/testdata/chain-redact-v1.json`,
  `crates/core/tests/redact_corpus.rs`) differ and `verify.sh` will report a different hash for 0.9.22; nothing else differs.

## 0.9.21
Attack map data, session course, TLS findings and new detection checks. Strand A (data for the attack map): web traffic per website, packet counters, SSH session course, inventory additions. Every new part can be switched off on its own
and fails open (a missing tool, permission or format never stops the agent); the new messages are additive (an older central server ignores them).
- Web traffic (`WebStats`, new message 21): per website (host name from the log line, else the one website of the log file from the web server configuration
  or the file name, else `_none`; at most 32 websites + `_other`) and 5-minute bucket: requests by status class, method, kind of path (page, asset, API,
  login, admin, other), kind of referer (direct, search engine, external, none; the text is dropped), bytes, attack classes (from the existing detection),
  and an estimate of the number of distinct visitors from a 4096-bit bitmap (no address, no URL leaves the server). Costs about 0.3-0.8 microseconds per
  log line and under 100 KiB of memory; a CPU guard (3 %) marks a bucket as a lower bound. Off: `TYROSD_WEB_STATS=0` or `web_stats = false`.
  Log formats: Combined/Common (as before, plus the referer), vhost_combined, and one JSON object per line (Caddy, Traefik, nginx `escape=json`);
  the inventory shows per log file the format found and how many lines were understood (`web.formats`).
- Packet counters (`MetricPoint.net`): the agent's own drop rules in `inet tyrosec` get a `counter` (rules written by an older agent are replaced in ONE atomic
  nft call, only the own chain is touched, the blocks stay), the kernel's reset and no-port counters, and the sums of the foreign drop rules (policy DROP,
  ufw, fail2ban, Docker, ...) read from `iptables-save -c` / `nft list ruleset` every 10 minutes (sums per category, no address). Off: `TYROSD_NET_COUNTERS=0` or
  `net_counters = false` (no counter is added, nothing is read).
- SSH session course (`SessionReport`, new message 20, plus `LoginEvent` fields 14-19): which programs a logged-in user started, `sudo`/`su` with the target user,
  persistence places (authorized_keys, cron, systemd, rc.local, shell rc), file clean-up, from the login to the end of the session; found by the kernel audit
  session id (fallback: the parent chain, marked as less certain). OFF by default: only when the central server releases it (`policy.session`) and `session = false`
  is not set in agent.toml; `TYROSD_SESSION=0` always switches it off. Command lines are masked like the attack chains; limits: 1000 actions, 32 KiB, 60 reports per hour.
- Inventory: `apps[].vhosts` (host names of the website an app serves), `containers[].image_ref` (Docker image name, tag, creation time), `firewall.counters`,
  `egress_web` (numbers only), `chain_state`/`chain_dropped`, `ebpf.run` with `events_n`, `lost`, `gaps`, `agent.update_history` (last 10 update attempts, with the byte count)
  and `agent.build` (standard | sensors).
- Updates: a sensor build never turns into the standard build by itself. The update takes `tyrosecd-sensors-<arch>` from the same signed manifest; when the release has
  none the update is HELD (state `held`, told once in 6 hours) and nothing is downloaded or replaced.
- Admin login from a new source (`admin_login_new_source`, trial rule, severity info): a SUCCESSFUL admin authentication is recognised from the access log by the endpoint class
  (Shopware `POST /api/oauth/token` 200; WordPress, Joomla, TYPO3, Magento, PrestaShop, Nextcloud and phpMyAdmin pages that only a signed-in session gets answered with 200)
  and the source address is compared with a small list per website (256 addresses, 30 days, IPv6 as /64, no private or CDN addresses; state file `admin-sources.tsv`
  in the data directory, mode 0600). The first 7 days after the first start only learn and never report. Kept: address, website, endpoint class, time - no user name, password,
  URL, query or user agent. At most 20 reports per hour. Off: `TYROSD_ADMIN_SOURCES=0`. Costs well under 1 microsecond per log line.
  Review fixes (22.12.2026): the alert says "signed-in session" (a 200 proves a session, not an administrator); only STRONG requests (token request, admin-only pages such as
  `plugins.php`) count as evidence of a known administrator, never WordPress dashboard/profile pages, Nextcloud or phpMyAdmin; a source that hit two different applications or a
  website that answers the same size for three kinds of requests (catch-all page) is never evidence. State format v2 (first seen, strong requests, applications, flag); the
  state file and its folder must belong to the agent's user (no link, no group/other bits, folder not writable by others) or the module learns again; written through a
  random temporary name (`O_EXCL`, no link followed) and `rename`. An extension upload alert (`web_code_uploaded`) carries the line `Source known: first seen N days ago, M admin
  requests` ONLY when the source is a known administrator of that website (learning phase over, module on, state intact) - the centre downgrades the upload only with this line.
- Ransomware detection: one report state PER SIGNAL (rename, note, entropy, mass deletion) instead of one flag per process - a (downgraded) report of one signal no longer keeps the
  later, real signals of the same process from being reported. `mass_delete` carries `Deleted: N files counted, M of them in installer folders` (before `Examples:`; older centres
  ignore the line), the examples are spread over the whole wave instead of the 5 newest, and when real deletions follow a report that was almost only installer folders, the
  report is made once more with the new figures.
- Detection: PHP application servers (Laravel Octane, Laravel-S, Hyperf, Workerman, RoadRunner workers) count as web code (a shell below them is reported like one below
  PHP-FPM); `caddy php-server` and ReactPHP stay unrecognised. xmlrpc multicall bursts: new rule, OFF (`web_xmlrpc_multicall`), needs measured answer sizes first.

### Quick version (SSH session chains, TLS findings)
Completes the attack map for two trial paths. Both are additive, need the kernel sensors / the TLS observer (sensor build, local
switch) and change nothing in the standard release without a switch (no sensors = no program starts and no TLS findings to report).
- SSH session chains (needs the chain correlation, i.e. the eBPF sensors): a confirmed login (journal, not auth.log) from a source with at
  least 10 failed attempts in the last 24 hours opens a chain `login -> programs of the session` (root kind `login`, edge `authenticates`;
  `tyrosec.chain/1` unchanged). Only tools of the story are recorded (shells with arguments, `sudo`, `su`, `curl`, `wget`, `nc`, `python`,
  `crontab`, `ssh` ...), never `ls`/editors/pagers; the command line is redacted like every chain step. Parents are followed up to the sshd
  session process (8 levels); orphans (`nohup cmd &`) are joined by the audit session id and login uid from `/proc/<pid>/sessionid` and
  `loginuid`. A session chain is never reported as `critical` by itself, at most 60 reports an hour (new and updates together), and lives
  for 8 hours. Sending still needs the existing opt-in (`chain.conf send`).
- TLS findings reach the central server (shadow only): with the TLS observer on AND the central policy on and confirmed (`tls.ack`), each
  finding is reported as a detection `tls.<target>.<kind>` (rule, method, path without parameters, source address, status; never the excerpt,
  the match hash, the host name, headers or content), at most 120 an hour. The central server files it as a trial hit
  (`detect:tls_web_attack`), the attack map counts it under the TLS observer. A local `shadow` switch alone sends nothing.
- Review fixes of the 0.9.21 trial paths (2026-12-21):
  - **TLS notice version 2.** The notice of `tyrosecd tls enable` now names the sending of findings (the source address of a visitor is personal
    data). Findings leave the host only when the notice of version 2 was confirmed locally (`tls-mode.json` `text_version` >= 2, i.e. a new
    `tyrosecd tls enable --yes`) AND centrally (`policy.tls.ack_version` >= 2; a central server that says nothing about the version counts as
    version 1). A confirmation of the old text ("nothing is sent") never covers it: the observer still runs and counts, nothing is sent.
    `tyrosecd tls status` shows `notice_version` and `findings_to_central`; the inventory key `tls_state.findings_sent` is true only while
    the helper runs and sending is allowed (the central attack map shows "no counter" without it, never 0).
  - The permission is checked again whenever the queue is emptied (every 3 s): withdrawn = the queue is dropped, nothing is sent. The rule
    name follows the grammar of the central server (`tls.<target>.<kind>`, each `[a-z0-9_]` and 1 to 24 characters). The path keeps only plain
    words (`[A-Za-z_-]`, 24 characters) and file names with a known ending; every other segment (codes, numbers, tokens, `anna.meier`) is `*`
    (a user name written as a plain word cannot be told from a folder name and stays). Trial period of the central rule `detect:tls_web_attack`
    (`rule_shadow`): 90 days from 2026-12-20, i.e. until 2027-03-20 - **follow-up date 2027-03-15**: decide then, afterwards the findings alert as "medium".
  - **Session chains, assignment.** The weak link "user + time" (only where the pid of the log is not an sshd of this pid namespace) now applies
    only to the first program of a session, only when exactly one session of that user is open in the window, never to an sshd process itself
    (the monitor of another connection), and not when the parent started after the login line. Two sessions of one user: nothing is assigned.
    Members of a session (shells, tools) are checked by `/proc/<pid>/stat` start time and parent; an exec of a known pid below another parent, a
    changed start time, an ended session process or half an hour without use (where not verifiable) ends the entry. The kernel counts process
    exits but sends no event, so ends are noticed by these checks (`chain::note_exit` is wired and ready for an exit event).
  - A session chain is an incident only with a step that reaches out or settles in (connection, new file, download with a URL, `crontab` that
    changes, `at`, accounts, kernel modules) and is reported as `medium` (trial); `bash -c` and `sudo` alone are an administrator's day.
  - Command lines of session steps: masked together with the program name (rules for `mysql -p`, `curl -u`, `sshpass`, `openssl -pass` need
    it), before shortening, on the live way and on the replay of the ring (600 raw characters at most); new rules for `useradd -p`,
    `usermod --password`, `echo SECRET | sudo -S`/`su`/`kinit`.
  - The ring of recent program starts is emptied by `set_kill(true)` as well as by switching off, and pruned by time every second.
  - Not changed (design, documented): the login gate (10 failed attempts from confirmed sources) misses logins with fewer attempts, known
    credentials, or after 512 other addresses pushed the entry out - it detects "brute-force logins", not every session. In minimal mode
    (`chain.conf minimal`, no sensor) login chains are created and never filled (at most 32, 8 hours): harmless.

### Strand A: review fixes (2026-12-22)
- `sudo`/`su` target user: the options of `sudo` are read only up to the first word that is no option (`--`, bundled short options, `-ubob`, `--user=`, options with a value
  such as `-g -h -p -C -r -t -T -U -D -R` skipped, `VAR=x` skipped); the result must look like a user name or `#uid`, otherwise it stays empty (an argument such as
  `curl -u admin:secret` can no longer become a "target user" and leak).
- `tyrosecd update` by hand knows the build (standard or sensors) from the first line of `main()`; a sensor build is never replaced by the standard build.
- Foreign packet counters are read only where the kernel firewall is present (`/sys/module/nf_tables`, `/proc/modules`, else the symbol `nft_register_chain_type`;
  legacy `iptables-save` only with `/proc/net/ip_tables_names`); otherwise the state is `unsupported` and no program is started; reading runs in its own thread with a
  time budget (5 s per call, 12 s in total), `nft -t` (terse) first. No kernel module is loaded by the agent.
- Session search at login: back-off 0.25/0.5/1/2 s, at most 2 `/proc` scans per step (instead of 60 full scans per login); no scan while the session model is off.
- Web statistics: names known from the web server configuration may use all places, unknown host names at most 8 per bucket, the rest counts under `_other`.
- Counters of the own drop rules: migration per rule also when IPv6 rules are created anew; nft without JSON is probed once and then `unsupported`.
- Masking of command lines: new rules for `ssh-keygen -N/-P`, `openssl -k`, `-U user%password` (smbclient and others), `xfreerdp /p:`, here-strings
  (`chpasswd <<<`), `echo SECRET | sudo -S`; the pipe rule also knows `kinit`, `cryptsetup`, `su`, `smbpasswd`. 8 new cases in the shared corpus
  (`testdata/chain-redact-v1.json`, runs in the agent and in the ingest).
- Transparency: new `tyrosecd status` (version, build, last update attempt, session model from `session_state.json`); a journal line at every change of the session mode;
  the inventory shows `agent.session_state` (mode, central, local_allowed, env_off, counters).
- Smaller: the web statistics keep no string per line; `legit_login` entries expire; the session thread sleeps 2 s while off; a status outside 100-599 gives no line.
- PHP application servers: Workerman `start.php` counts only with `workerman`/`webman` in the path or the daemon flag.

### Lab fixes (2026-12-22, RC 2)
- Packet counters on kernels with the firewall built in (WSL2, some embedded kernels) work under the hardened service unit again: the check "is nf_tables there?" no longer
  depends on `/proc/kallsyms` (hidden by `ProtectKernelTunables=yes`). Order: module entries, readable symbol list, then the kernel build configuration
  (`/boot/config-<release>`), and when none of them can tell the reader simply tries and classifies the answer of `nft`. The unit is not loosened.
- `cred` (web statistics): an ordinary `xmlrpc.php` call answered 200 with a normal size (Jetpack, WordPress app) is no failed login any more; a refusal (401/403/429), the
  big answer of a multicall and the small fault answer still count.
- `apps[].vhosts`: two server blocks with the same webroot (nginx and Apache) keep all their names.
- `egress_web` also counts programs below a web server process (a web shell runs `curl` below PHP). Still a snapshot: connections that are over when the inventory runs are not seen.
- Session model: program starts of a login session that come before the login line (journal delay) are kept for 30 s and added; the same login line twice opens one
  session; `actions_complete` is false when the buffer for early starts overflowed. `dropped` stays a lower bound.

### Known limits (0.9.21)
- The session model and the TLS findings are trials: off by default / shadow only, nothing reaches the central alert list as more than "medium".
- The session chain gate (10 failed attempts from confirmed sources) misses logins with fewer attempts; in minimal mode (no sensor) login chains stay empty.
- The own iptables fallback is not counted (the counters need nft); `session` in `agent.toml` acts at the start only; the kernel sends no process-exit event
  (ends are noticed by checks every few seconds).
- Own packet counters on kernels with modules and an unused firewall are tested only on a kernel with the firewall built in (WSL, also under the hardened unit), not yet with loadable modules; on a kernel without a readable configuration and without module entries the reader tries `nft` once per 10 minutes (the kernel may load `nf_tables` then).
- Without a central server that understands messages 20/21 (`WebStats`, `SessionReport`) these data are skipped without breaking the chain: deploy the ingest first.
- `admin_login_new_source` only learns for the first 7 days after the first start (no report), and needs strong requests before it counts a source as known.

### Follow-up
- **2027-03-15: TLS trial run** - decide on the central rule `detect:tls_web_attack` (trial until 2027-03-20, afterwards "medium"), based on the measured findings; check the
  notice version 2 confirmations and the false-alarm rate of `admin_login_new_source` and of the session chains.


## 0.9.20 (unreleased)
Optional kernel sensing (eBPF), HTTP block, attack chains, rule-set trial and patch inventory: everything that acts or sends
is OFF by default on every server and needs a local switch. **This is not "exactly like 0.9.19" without a switch**: the
standard release (no sensors, nothing switched on) differs from 0.9.19 in the points of the next list. Sensors never replace an older
source, no new rule runs as a real alarm (trial rules only write a local log), and nothing the agent does to the host
(blocking, quarantine, firewall) is new unless `actions enable block_http` / `http_block_enforce` is set by a person.
- What is new in the standard release WITHOUT any switch (review 2026-12-19; read before a fleet roll-out):
  - Reading, no new action: the inventory has the new keys `updates` (pending package updates, read from the host's own package
    index files; at most one scan on an index change, 12 s and 1.5 GiB limits, a run costs roughly 0.2 s CPU and 2 MB of memory on a
    large apt index), `ebpf` (capability, passive: files only, see below), `tls_probe` (TLS readability of the running web servers, at most every 6 hours:
    reads `/proc/<pid>/comm`, the ELF header of the web server programs, `/proc/modules`; `TYROSD_EBPF_PROBE=0` switches it off with the eBPF probe) and
    `agent.http_block` (state of the block). `updates` now takes part in the inventory fingerprint (a changed list of pending updates resends the inventory).
  - New threads: `chain-send` (1 s clock, reads `chain.conf` every 5 s, the file normally does not exist), `ebpf-probe` (once, 45 s after the start, then ends),
    `tls-supervisor` (every 30 s reads the small file `tls-mode.json`, normally absent). A once-per-boot child process for the eBPF probe exists ONLY in
    sensor builds or with the local key / `tyrosecd ebpf probe --active` (see below).
  - Web detection changed (no switch): a single-page application that answers every probe address with the same page now gets one info hint "Application
    answers every address with HTTP 200 (catch-all)" instead of an alarm; a newly created PHP file is matched by its exact path, and standard names (`index.php`,
    `admin.php`, `wp-login.php` ...) written together with 20 or more other files within 30 minutes are no new file (an attacker who replaces such a
    file during an update wave is not reported as "new PHP file" in that time; upload, cache and tmp folders stay sharp); `web_post_php_upload_dir` is `high` as before for every
    file the agent saw created, for strong unusual names (`.phtml`, double endings, hidden or 1-2 character names, shell words such as `c99`/`wso`), for files younger than 14 days,
    for files whose first 4 KiB call `eval`/`assert`/`base64_decode`/`system`/`passthru`/`shell_exec`/`exec`/... (read only, only for this POST, once an hour per file and address) and wherever
    the file cannot be looked at (unknown web root, file not found), and only `medium` for an existing, older file with an ordinary name and a clean head (plugin and connector
    scripts; names like `upload.php` or a long hex name decide nothing alone), the evidence says why (`file_check`). Known limits: the modification time is set by whoever writes the
    file (it only ever adds a reason for `high`), a web shell whose first 4 KiB are clean (long comment header, payload behind it) or that is obfuscated without these calls is `medium`; xmlrpc brute force counts refusals (401/403), answers of 8000 bytes and more and single 300-600 byte fault answers from addresses without other answers,
    a few passwords per `system.multicall` (answer 600-8000 bytes) are only caught by the general login-attempt counter (15 within 2 minutes), not by the xmlrpc rule;
    the client address behind a proxy comes from `trusted_proxies` only, a public peer that forwards at least 5 different addresses in 10 lines is taken for an edge
    server and never blocked (an attacker who rotates 5 or more forged `X-Forwarded-For` values is not blocked either: fail-safe, he is still reported; with log formats
    that carry the field keep `trusted_proxies` maintained).
  - Counters and statistics: statistics of probe requests carry the way the client address was determined (`peer`, `resolved`, `unknown_proxy`); new counters in the
    inventory for the chain and TLS state exist only after a switch.
  - New alarm texts: the catch-all hint above and the `file_check` line in the upload-POST alarm; all other new rules are trial rules (local log only).
  - Cost: about 0.3 to 0.7 microseconds more per access-log line for the client-address check (an index over the CDN ranges instead of a list walk), about
    1 microsecond for the catch-all check on 200 answers; the rule-set trial costs nothing while `web_oss` is off.
- Update download more robust (no switch, affects only `tyrosecd update` and the automatic update): an idle timeout (60 s without data, 20 s to connect) replaces the fixed 120 s limit, so
  a slow line (for example 17 KB/s) no longer fails; an interrupted download is resumed (`Range`/`If-Range`, partial file in `update-dl/` with owner-only rights, checked against the signed hash before anything is installed);
  free space is checked first. The signed manifest may carry an optional compressed entry (`<file>.zst` with `raw_sha256`/`raw_size`): it is decompressed inside the agent (no external tool, output limited to the
  signed size), and ANY problem with it (missing, wrong hash, damaged, too large, no space) falls back to the plain file in the same run: the plain file is always the last way. The running version stays untouched until
  the whole file is verified (rollback guard unchanged). Older agents read only the entry of their own file and are not affected. The inventory has `agent.update` (state of the last update attempt: variant, bytes, result, error) and `tyrosecd update` shows it.
- Order for a roll-out with attack chains: update the central server (ingest) FIRST, then switch `send` on in `chain.conf` on any server. An older ingest
  does not know the chain update and takes every report of a growing chain as a new event; the agent therefore sends an update of an already
  reported chain at most once a minute (was 10 s) - except an escalation to `critical`, which goes out at once - and a last report leaves when the agent stops, restarts or updates (what still waits for its quiet time or its update interval is sent first).
- `web_oss` trial rules (migration `web_oss_rules_shadow`) run in the probation table for 90 days; after that their hits would appear as real
  alarms: decide before the date whether the rules go live or are removed (reminder: 2027-03-19 at the latest).
- Build: the standard build and the standard release do NOT contain the sensors (`cargo build --release -p tyrosd-cli`); a build
  with sensors is a separate artifact (`--features ebpf,tls-bpf`, `tyrosecd-sensors-<arch>`, BPF objects from `ebpf/build.sh` and `crates/tls/bpf/build.sh`; the
  build stops when an object is missing or does not match its recorded hash: `ebpf/obj/SHA256SUMS` and the checked-in `crates/tls/bpf/SHA256SUMS`). See `ebpf/README-release.txt`, `VERIFY.md`.
- Attack chains (`tyrosec.chain/1`, trial, OFF by default; stage M0 of the chain view). The correlation of web request, program, connection and new web file (stage E3) now produces a structured chain: nodes (request, process, connection, file, action) with source, time precision, ATT&CK tactic/technique and an `outcome` that is `succeeded`/`blocked` only when a named evidence says so (HTTP status, kernel exec, file event, measure result; otherwise `unknown`), edges with a confidence and their basis (kernel, fanotify writer, path match, time window only) and written-down gaps (sensor lost, no writer known, log line not yet there). Argument lines, paths without query strings and all text values are redacted. Sent as JSON in the new optional field `chain` of a detection (protocol stays 1; an older central server ignores it). Switch: the file `chain.conf` in the data folder with the words `send` (report to the central server) and/or `minimal` (without the kernel sensors: only access log and new web files); no file = nothing happens; `TYROSD_CHAIN=0` switches it off. Flood brake: a chain goes out after 4 s of quiet, again when it grew (at most every 60 s since 0.9.20 review M4), at most 30 new chains an hour, and at most 300 an hour even for a web program that connects out or writes a file (beyond that only a counter moves; chains already reported keep their updates). New optional fields: `session_pid` in the login event (sshd session process), `affects` in the action result (`new`, `existing`, `both`).
- Attack chains, review fixes (M0): a port scan or file flood from a web shell no longer costs the sensor thread (distinct connections per chain are bounded to 64, the rest is counted in the `more` node, the chain is copied for the report only at powers of two); `TYROSD_CHAIN=0` also stops the in-memory correlation of the full mode; requests are placed at the time of the access-log line (not the time it was read; without a readable time the node says `inferred` and carries a `log_delay` gap); a new file of an unknown writer (inotify, scan) is attached only when a request or a program command line of the chain names it, weakly (0.4) and never makes the chain critical; the alert detail names the chain (`chain=<id>`) so that every chain keeps its own alert; the text redaction (`scrub`) was widened (quoted values, `user:pw@host`, URL passwords with `/` and `@`, `-p`/`-a`/`-w`/`-P`/`--user` forms, headers and cookies, hex/base64 by look, URL encodings, all kinds of white space, zero-width and full-width forms; request paths lose `;params`), file names keep their look; the shared test corpus grew from 38 to 165 cases.
- eBPF sensors (stage E1/E2, observers only: they read and report, never block, change or kill anything). Four groups can be
  switched on per server: `exec` (program starts with command line, parent name, user, cgroup id and program end - closes
  the gap of short-lived programs that are gone before /proc can be read), `net` (TCP connect attempts and accepts with the
  process, aggregated per process/target, a new target at once and then every 10 s), `udp` (UDP sends per process/target
  without payload, DNS/NTP/mDNS are only counted), `integrity` (kernel module loads, `bpf(2)` program loads by other
  programs, `memfd_create`). Needs the capability probe to say level A (kernel 5.8 or newer with BTF and ring buffer).
  How: `sudo tyrosecd ebpf enable [--sensors exec,net,udp,integrity] [--mode auto|on] [--live]`; `auto` (default) also needs the
  central policy for this server, `on` is a local decision. Undo: `tyrosecd ebpf disable`. `tyrosecd ebpf status` says what
  would run and why not. Hard switches: environment `TYROSD_EBPF=0` and the file `ebpf.disable` in the data folder.
  `enable` writes the systemd drop-in `tyrosecd.service.d/ebpf.conf` (allows the system calls `bpf` and `perf_event_open`,
  nothing else of the unit hardening changes; `disable` removes it); it takes effect after `systemctl daemon-reload &&
  systemctl restart tyrosecd`.
- Safety: the programs are loaded by a helper process (`tyrosecd ebpf-worker`, child of the agent, low priority, not
  dumpable, first target of the OOM killer, ends with its parent). The programs hang on descriptors of the helper only, so
  when the helper or the agent dies - also with `kill -9` - the kernel removes every program at once. A kernel-side rate
  limit per group and loss counters apply. The agent switches the sensors off by itself, for good on that kernel until
  `tyrosecd ebpf reset`, when: the verifier or the kernel refuses a program, the self test (a marked program must be seen)
  fails, or the kernel reports a machine check, a bad page or an oops/BUG a second time after the programs were loaded
  (taint flags of `/proc/sys/kernel/tainted`; the kernel log is not used: the unit does not allow reading it and its text
  contains process names that local users choose). LOAD and trouble that can come from outside are no reason for a permanent
  switch-off: when more than 5 % of the events are lost over 5 minutes, the helper uses more than 2 % of a core or 64 MB, the
  agent's own handling of the events costs more than 2 % of a core or grows by 64 MB, the helper dies more than 3 times an
  hour or is silent for 20 s, or the kernel reports trouble for the first time (a soft lockup, which also happens on overbooked
  VMs, only ever pauses), the sensors PAUSE (10 minutes, then 30 minutes, 90 minutes ... up to 6 hours) and start again. A
  pause names the cause (the user and program that started the most programs) in the status and in the trial log. Process ends
  are only counted in the kernel (no event per exit), the agent takes events through a bounded queue and counts what it had to
  drop. The older
  sources (proc connector, fanotify, /proc) are never switched off by any of this.
- Comparison and live mode (`exec`): by default the kernel events are only compared with the proc connector (counters
  `both`, `new_only`, `old_only`, `argv_gain` under `ebpf.run.exec_compare` in the inventory). With `--live` (local key AND
  central mode `live`) a program that was already gone when the proc connector looked is taken from the kernel event
  instead of an empty entry, so existing rules see it completely. Command lines are redacted like before.
- Trial rules (local log `ebpf-shadow.jsonl`, 1 MiB per file with three rotations, owner only, nothing is sent; the same hit is
  logged once per 10 s with a count of the identical ones, at most 60 lines a minute, the rest is counted): `exec_from_temp`, `exec_from_fd`
  (container runtimes excluded), `web_spawns_tool` (shell/download tool below a web process), `kmod_load`,
  `bpf_load_foreign`, `memfd_create`, `udp_web_egress`, and chains (`ebpf_chain`, not to be confused with the real attack-chain alarm `chain`: web request -> program -> connection -> new
  file within seconds, with confidence and gaps) from the access-log reader and the kernel events. Exceptions (for
  example `systemd` loading BPF, a container runtime starting programs through a descriptor) hold for the program FILE
  (a system folder, matching name), not for the name a process calls itself.
- A central policy with `"disable": true` for `ebpf` switches the sensors off even where the local key says `on`.
- Limits: x86_64 and aarch64 only; needs a build with the BPF object (`agent/ebpf/build.sh`, clang); the sensors do not
  see programs started before they were switched on; `exec` argument text is cut at 1 KiB (padding in front can hide later
  arguments; the program file and name are always complete); system calls of 32-bit programs on a 64-bit kernel are not seen by
  the system-call hooks (module load, `bpf`, `memfd_create`). A release build stops without the BPF object (see
  `ebpf/README-release.txt`).
- eBPF capability probe (`ebpf` in the inventory: `level` A-D, `reason`, `features`, `kernel`, `probed_at`, `check` = `passive` | `active`): the STANDARD
  build reads files only (`passive_only`): kernel version, `/sys/kernel/btf`, the kernel configuration (`/proc/config.gz` or `/boot/config-*`), lockdown,
  tracing file system, `perf_event_paranoid`, `unprivileged_bpf_disabled`, the rights of the agent, the virtualisation (OpenVZ, LXC, Docker, gVisor, WSL,
  Firecracker) and the block list; no process is started and no `bpf(2)` call is made. The ACTIVE part (a child process with a 2 s limit, low priority and no core dump that creates
  a map, loads a two-instruction program and a minimal BTF) runs only where somebody asked for the sensors: in the sensor build, with a local key (`tyrosecd ebpf enable`) or
  once on request with `tyrosecd ebpf probe --active`; and then only on kernel 5.8 or newer WITH kernel BTF that is not on the block list. Never actively probed: every
  kernel below 5.8, kernels without BTF, and - by the NAME of the kernel and by `/etc/os-release`, not by the version number alone, because back-port kernels hide their age - every
  enterprise-Linux kernel (`.el7`/`.el8`/`.el9`/`.el10`, RHEL family 9.3 and older, `5.14.0-NNN`), Oracle UEK of every version, Amazon Linux 1 and 2 (also with the 5.10 kernel;
  Amazon Linux 2023 is allowed), SLES/SUSE (`-default`, `-azure`, `-15NNNN` builds: no positive list yet), Debian 9/10 (also back-port kernels: `.deb10`, `~deb10`, `ID=debian` up to 10),
  Ubuntu 20.04 and older (also HWE kernels 5.8-5.15), OpenVZ/gVisor, lockdown `confidentiality`. Unclear release strings are blocked; a prefix like `linux-5.10` is read as `5.10`. The lists
  apply to every way of starting the probe (sensor build, local key, `--active`). `tyrosecd ebpf probe --active --force` lifts the lists (and the 5.8 limit) after a clear warning: only on a test machine you can reboot. It never attaches a program, never starts a sensor and uses no new
  library. The result is cached per boot (`ebpf-probe.json`; a passive answer is not reused once the active probe is asked for); any failure is level D with the reason
  `probe_failed`. `tyrosecd ebpf probe` runs the (passive) check again and prints the result; `TYROSD_EBPF_PROBE=0` switches off the probe thread and the TLS measurement (`tls_probe`, `ebpf` in the inventory stay empty);
  it does NOT switch off the `updates` scan, the `chain-send` thread (1 s clock, reads `chain.conf` every 5 s) and the `tls-supervisor` thread (only `TYROSD_TLS=0` stops that one). The TLS measurement runs in
  its own thread with a 5 s limit (`tls_probe` then says `timeout`), so a program file on a hanging network file system cannot block the inventory thread. The cache `ebpf-probe.json` is owner-only (0600).
  Extra kernels can be excluded by a local file `ebpf-blocklist.txt` in the data folder (one part of a kernel release per line).
- `tyrosecd ebpf enable` and `tyrosecd tls enable` in a build without sensors (the standard release) stop with "This build contains no sensors" and write nothing: no local
  key and no systemd drop-in (`SystemCallFilter=bpf perf_event_open`). The lab switches `TYROSD_TLS_RATE`, `TYROSD_TLS_CONN_OFF`, `TYROSD_TLS_FORCE_SYSCALL`,
  `TYROSD_TLS_POLL_SECS` and `TYROSD_TLS_LAB_POLICY_FILE` are read only by lab builds (feature `lab`); a release ignores them.
- TLS readability measurement (`tls_probe` in the inventory), at most every 6 hours: running nginx/Apache/HAProxy/Caddy/
  LiteSpeed/lighttpd/h2o processes, whether the program file is linked dynamically (ELF header and `DT_NEEDED` are read, the
  file is never executed), the TLS library (`libssl`/GnuTLS/NSS/wolfSSL/mbedTLS from the program file or `/proc/<pid>/maps`),
  UDP 443 (HTTP/3), kernel TLS (`/proc/modules`, `/proc/net/tls_stat`), and Go/Node.js/Java programs that listen on a TLS port.
  `tyrosecd ebpf tls` shows it.
- Limit: the kTLS flag is a host-wide hint, not per web server; the web server version comes from the package list.
- TLS observer for web servers (stages T1-T3, **off by default, observer only**, not part of the normal build: needs the compiled BPF
  object, build feature `tls-bpf`). Only a person switches it on, per server: `tyrosecd tls enable --yes` (shows the notice first;
  needs eBPF level A; a soft hint, no block, if mail services run on the server), `tyrosecd tls disable`, `tyrosecd tls status|scan|shadow`;
  `TYROSD_TLS=0` switches it off for good. When on, uprobes on `SSL_read`/`SSL_write` of the web server's own OpenSSL (nginx; Apache
  mod_ssl; dynamically linked `libssl`, symbols visible) hand the decrypted request bytes to a helper process (child of the agent) that
  reassembles them in memory, parses HTTP/1.1 and HTTP/2 strictly (every size limited, malformed input drops the connection), judges body
  fields, JSON values, multipart fields and the headers the access log never carries with the same web rules as the log lines, and keeps
  **only findings**, as counters and in a local probation file `tls-shadow.jsonl` (rule, place = target/offset/length, salted hash of the
  match and a short excerpt of the match itself in which every word that is not part of an attack vocabulary is replaced by `*`; nothing
  of what visitors wrote around a match is kept). Probation mode: nothing is reported as an alert, nothing of the findings is sent to the
  central server. The clear text is never written to disk and never leaves the server (it is wiped after judging and not swapped out).
  Nothing is blocked or changed in the web server; static and Go programs, other TLS libraries (GnuTLS, wolfSSL, ...) and stripped
  libraries are reported as "not supported" and left alone. Who is observed: only web servers that run from root-owned files below
  root-owned directories, as root or as a worker of a root master (at most 8 library files); the kernel part filters by name AND
  identity, so a local user who calls a process "nginx" delivers nothing. The client address comes from the socket; `X-Forwarded-For`
  and `CF-Connecting-IP` count only from proxies listed in `tls-proxies.txt`. The kernel part sheds a flood itself (counted) and the
  helper answers load in steps (fewer calls, then drop state; it stops only for a runaway no traffic can explain - 30 % CPU for a minute -, never
  by load from outside); a stop is never for good (pause 15 min, 1 h, then 6 h).
  The kernel unloads every probe when the helper ends. New inventory key `tls_state` (only after the first switch-on).
- TLS observer, what is judged (a lower bound, every gap is counted): a request head is judged at once, not after its body; an `Upgrade`
  header alone does not end the reading of a connection (only the server's `101` does); heads that break the grammar (control
  bytes, bare LF, HTTP/2 rule breaks) are judged leniently and counted (`tls_reqs_lenient`); long bodies are judged in windows (not
  only head and tail), JSON with more leaves than followed is judged as raw text as well; all headers except credentials, user agent and
  `sec-*` are judged. Memory is counted honestly (HPACK table, header blocks, buffers) with hard limits per connection and in all.
- TLS observer, second review (what changed): HTTP/2 header decoding has a cost budget (decoded bytes, per connection and for the helper)
  instead of a call counter: a header block over it ends that connection as a counted gap (`tls_h2_cost_gaps`), the helper keeps running;
  decoy streams in front of a head cannot push it out; a bare LF ends a line as in nginx and Apache (body and next requests stay
  visible, counted as lenient); a flood is answered fairly (small bucket per connection and a reserve for calls that start a request in the
  kernel, a cheap pre-check judges requests with attack patterns even over the judging budget: `tls_reqs_priority_judged`) and every
  window in which something was shed is announced (`blind` line in the shadow file, `blind_windows` in the state: findings of that
  time are a lower bound); the excerpt of a finding masks numbers of two digits or more, runs of numbers, values behind fields with a
  personal or secret name and opaque path segments; a reflected `HTTP/1.1 101` ends the reading only as the first write after an `Upgrade`
  request; in a nested pid namespace (WSL2, container agent) a foreign process is accepted only as a web server user inside the cgroup of
  a trusted server, finished processes leave the kernel lists at once, the parent of the master (init) is no longer trusted; behind a listed
  proxy only `X-Forwarded-For` (from the right) counts unless the proxy is listed as `cf` / `real-ip` in `tls-proxies.txt`
  (`10.0.0.0/8 real-ip`); the BPF object is built without a host `vmlinux.h` (`core.h`, pinned clang, both architectures on any host) and a
  release accepts only the object whose SHA-256 is in the checked-in `bpf/SHA256SUMS`.
- Limits: HTTP/2 connections that existed before the sensor attached stay unreadable until they end (counted as `preexisting`);
  HTTP/3 (QUIC) is not readable; kTLS and statically linked OpenSSL are not readable; the probes sit on the library file, so another
  container with the same library file triggers them too (filtered by program name in the kernel); of a body the first 64 KiB and the last 16 KiB are
  judged (what lies in between is counted: `tls_payload_beyond_window`).
- TLS observer, central policy: `tyrosecd tls enable --auto` starts the observer only together with the central policy (key `tls`:
  `enabled` and the consent `ack`, `mail_ack` where mail services run); the local key (`tls-mode.json`) is always needed as well.
  The central server can stop it at any time: `disable: true` or `enabled: false` ends the helper (probes unloaded) and prevents a start
  also where the local key says `shadow`. An older central server without the key `tls` changes nothing (the local key alone decides).
  The eBPF trial rule for chains is now called `ebpf_chain` (the name `chain` belongs to the attack-chain alarm).
- Pending package updates (`updates` in the inventory, patch automation stage S0): read only from what the host already has (apt
  package index compared with the dpkg status; dnf/yum cached `updateinfo.xml` advisories compared with one `rpm -qa` call); no
  `apt update`, no package manager refresh, nothing is installed. Security suites and CVE ids are marked, `index_age_s` says how old the
  host's own index is; unsupported systems say `unavailable` with a reason. Cached by file time stamps, bounded in time, bytes and
  entries, fail open.
- TLS observer, Apache: the peer of a connection comes from Apache's own connection record (one extra probe on `SSL_set_ex_data`,
  once per connection, offsets of the public `conn_rec`/`apr_sockaddr_t`, every read checked twice) instead of a host-wide
  system-call tracepoint; a mismatch is counted (`apr_bad`) and never gives a wrong address, and only after the kernel program
  accepted program name AND identity of a trusted web server. If the layout does not fit at all (three refusals, none accepted),
  the agent falls back once to the system-call way (`syscall_fallback` in the statistics). cPanel EasyApache (`libssl-ea.so`) is
  recognised by name (not tested with a real EasyApache installation). Lab: Ubuntu 24.04 (event, worker, prefork), Debian 12, Alma 9.
- Fewer false alarms on single-page applications that answer every address with HTTP 200 (catch-all): when several different probe
  paths and/or the home page get the same size of answer (+-64 bytes, one hour, per website, 1 byte to 128 KiB), a request for a
  debug/admin tool or a sensitive file that is not on disk is reported once per hour as a hint (info, hardening: answer unknown
  addresses with 404) instead of an alarm; a real find of another size or a file that exists on disk stays an alarm.
- Web request patterns derived from open rule sets (OWASP Core Rule Set v4.31.0, Apache-2.0; SigmaHQ web rules, Detection Rule
  License 1.1): 112 patterns in nine groups (`sqli`, `xss`, `rce`, `php`, `traversal`, `rfi`, `scanner`, `exploit`, `protocol`),
  converted into the tyrosec pattern format and selected against corpora of harmless requests (a pattern that matched one of the
  training requests is not part of the pack; the stress corpus and the hold-out corpora are never part of the selection) and
  shipped with the licence texts and a notice (`crates/source-weblog/data/`; `tyrosecd licenses` prints them, every release
  carries them as `THIRD_PARTY_LICENSES.txt`). They look at path, query (first 200 characters), user agent, method and status of
  the access log only - never at request bodies, cookies or other headers, which an access log does not contain: this is a
  detector for attack attempts, not a web application firewall. Payload behind the 200th character of the query is not seen
  (the older rules have the same limit).
- Switched on only by `web_oss = true` in `agent.toml` (default off, read again every 30 s). A hit becomes a detection
  `web_oss_<group>` that the central server keeps in its trial phase; nothing is blocked. A request the older rules already flag
  (attack pattern, sensitive file, scanner path, login attempt, any detection of that request) is not reported a second time;
  the older rules are unchanged. Severity is `medium` at most, `info` for refused or unknown addresses (4xx).
- Groups: `web_oss_groups` in `agent.toml`. Default: `exploit`, `traversal`, `scanner`, `rfi`, `xss`. `sqli`, `rce` and `php`
  (they match operator and shell words that harmless requests contain: GraphQL, OData, comments) and `protocol` run only when
  named; `all` selects every group.
- Load and memory: paths longer than 512 bytes are shortened (head and tail) before evaluation, the result caches are bounded by
  bytes (about 2 MiB), a prefilter skips patterns that cannot match a value, and the patterns may use at most 3 % of one CPU core
  per second (above that, and above 2000 requests per second, requests are sampled). Sustained overload (30 seconds in a row)
  pauses the patterns for five minutes and frees the caches. Everything is counted and shown in the inventory (`web.oss`:
  evaluated, sampled, paused, shortened, cache size). Nothing is queued; the older rules are not affected.
- Development tools: `examples/oss_eval.rs`, `examples/oss_load.rs`, `examples/oss_stress.rs`; tests in `tests/oss_pack.rs`.
- HTTP block and trusted client address (blocking plan S0-S2): optional and off by default; nothing changes for existing installations.
- New action `block_http` (`tyrosecd actions enable block_http`): blocks an attacker address for web traffic only (TCP 80/443, UDP 443),
  IPv6 as the whole /64, longest `max_block_days` (default 7), never permanent. Own sets `web4`/`web6` and chains in the agent's own
  nftables table `inet tyrosec` (the existing `block_ip` is untouched; no ufw/firewalld/Docker rules are changed; the kernel timeout
  ends every block). Without `http_block_enforce = true` in agent.toml the agent only answers "shadow: would block ..." and changes nothing.
  `http_block_docker = true` adds a `prerouting` chain (priority -150) so ports published by Docker are covered too (lab proof first).
  Without nftables nothing is blocked (report only). The inventory reports mode, capability and active blocks (`agent.http_block`).
- Never blocked, checked in the agent as well: private/loopback/CGNAT, the central server, DNS resolvers, admin logins of the last
  30 days (also an admin address inside the same IPv6 /64), the local allowlist `block_allow`, the exposure check (`outside_probe_ips`),
  verified search-engine crawlers (reverse and forward lookup), proxy-like addresses, and every address whose origin the central server
  marked `unknown_proxy`.
- Trusted client address: the TCP peer of the access log is the truth. A forwarded address (extra quoted log field, e.g. `X-Forwarded-For`
  or `CF-Connecting-IP`) is used only when the peer is listed in `trusted_proxies` in agent.toml; the chain is read from the right. A private
  or CDN-range peer without such a list is reported as `unknown_proxy` (statistics field `trust`) and is never a basis for a block.
- Review fixes (independent review of 2026-12-19): the action may carry `addr` (the real IPv6 attacker address; `ip` is the base of the
  /64) and every protection runs against both, an allowlist entry anywhere in the /64 protects the whole /64; the search-engine check has
  three results and a DNS failure never blocks (unclear is not cached, more crawler domains, at most 4 lookups at a time); more CDN/WAF
  ranges (Fastly, CloudFront, Sucuri, Imperva, Google load balancers) and an edge heuristic (a peer whose lines mostly carry a different
  forwarded address is `unknown_proxy`); `xmlrpc.php` counts as a failed login only for 401/403 or the big answer of a multicall (not every
  POST); a POST to PHP in the upload folder is `high` only for a file the agent saw created (`file_new` in the detail), else `medium`;
  switching `http_block_enforce` back lifts the blocks in operation; the inventory reports `can_enforce` (true only with nftables);
  statistics carry `req`/`good` (all and ordinary requests of the address in the last hour).
- Second review fixes: a newly created PHP file is found by its exact path (web root + URL path) only, standard names (`index.php`, `wp-login.php`,
  `wp-admin/*.php` ...) written together with many other files (core update, deploy) are no web shell, files in upload/cache/tmp folders stay sharp;
  POST, login addresses and PHP in upload folders no longer count as ordinary requests (`good`); the forwarded-address edge heuristic needs 10 lines with
  5 different forwarded values (an attacker's own `X-Forwarded-For` stays blockable); one wrong login through `xmlrpc.php` (HTTP 200, small fault answer)
  counts again as a failed login unless the address got other kinds of answers; the CDN/WAF ranges are generated from the vendors' own files by
  `ci/local/cdn-ranges.py` (Fastly, CloudFront, Imperva, Cloudflare, Sucuri documentation, Google load balancers).
- Fixes after the lab end-to-end test (2026-12-21): (A1) a PHP command line program (`php`, `php8.x`: `artisan schedule:run`, composer, wp-cli, cron jobs) no longer counts as a web
  worker: the shell or tool it starts is no start of an attack chain and no `web_spawns_tool` hit; `php-fpm*`, `php-cgi`, `lsphp`, Apache, nginx ... count by name as before, `php` only below such a
  web server (the sensor decides at the start of every PHP program whether it is web code and hands that down to the PHP programs it starts, so nesting `php` in `php` does not get out of sight; a PHP program nobody saw start stays web code as before). Also web code: `php -S`, `artisan serve`, `server:run` and PHP below `frankenphp` or `fcgiwrap`. Not recognised as web servers (known limit): Octane/Swoole/RoadRunner/Workerman/ReactPHP and `caddy php-server`. (A2) The patch inventory reads apt indexes in the LZ4 frame
  format (`*_Packages.lz4`, kept by apt on Ubuntu and in Docker images) with a small decoder of its own (pure Rust, no new dependency, memory bounded): before it said
  "unavailable / compressed_index" there. (F1, sensor build) `tyrosecd tls enable` writes the same systemd drop-in as `tyrosecd ebpf enable` (otherwise the service unit filters `bpf` and the helper
  cannot start); every stop of the TLS helper is one line in the journal with its cause; a new `tls enable` ends the pause after an earlier stop (at most once an hour), the notice before `--yes` names the widened rights of the unit (`SystemCallFilter=bpf perf_event_open`, `LimitMEMLOCK=64M`), `tls disable` removes the drop-in again unless the eBPF sensors are enabled, a unit that is a link or comes from /usr/lib/systemd/system is found too, and the observer waits for a restart only when it runs as the systemd service.
  (B1) The patch inventory chooses the update candidate by apt's pin priorities: of all versions the one from the source with the highest priority (500; `NotAutomatic: yes` = 1, with `ButAutomaticUpgrades: yes` = 100; the installed version counts with 100 or the priority of its own source). `bookworm-backports`/`jammy-backports` no longer inflate the count (Debian 12: 36 instead of 1, Debian 13: 15 instead of 0, Ubuntu 22.04: 25 instead of 23). Simple pins in `/etc/apt/preferences(.d)` (release a/n/o/l/v, version, package names with `*`) and `APT::Default-Release` are evaluated, read from files only; anything else (regex names, origin pins, priorities above 1000) sets the new inventory field `pins_ignored` and the numbers follow the default priorities.

## 0.9.19
Fewer false alarms and a few gaps closed. Rule of this release: a rule that decides on a name, a folder or a time window never
lowers a web shell pattern, a malware signature or a malware hash in code files; where a page cannot be judged (see
`known_shell`) it is checked in full. Limit: a plain `.html` page is judged by its content and the `.htaccess` files above it;
handler settings in the web server or PHP-FPM configuration are not evaluated.
- Reliability: the update manifest download is repeated on temporary failures (timeout, connection error, HTTP 408/425/429/5xx;
  3 tries, 5 s / 20 s pause plus up to 50 % jitter, nothing else is repeated - a bad signature never is). After a failed
  check the agent waits 10-15 minutes (before: always one hour) when the cause was temporary, one hour otherwise; consecutive
  failures double the pause (at most one hour), so a slow line does not download the binary again every quarter of an hour.
- The stop report ("last words") names a maintenance program that ran at that moment (logrotate, needrestart, apt/dpkg, dnf/yum,
  zypper, unattended-upgrades) - program name only, taken from the process table and therefore forgeable: informational, never a
  reason to lower a rating.
- Process starts without a command line: the heartbeat carries `exec_gone` (new, optional field), the part of
  `exec_no_cmdline` whose process was already gone when the agent read it (race with short-lived processes on small or busy
  hosts). The control center does not show this counter yet.
- `backup_deleted`: build output and dependency folders (`.next`, `.nuxt`, `.svelte-kit`, `.angular`, `.turbo`, `.output`,
  `node_modules`, `__pycache__`) are no backup folders; a rotation is not reported only if the deleted list is complete and
  every path carries one or two dates older than 7 days (the files of one or two old backup runs; counted over the whole life
  of the process, not per minute) and fewer than 50 files were deleted in total - three or more different old dates, 50 files,
  a recent date or an undated file are reported as before. Remaining gap: a process that deletes only the files of a single old
  day (fewer than 50) stays quiet. Deletions are rated one level lower only while ALL deleted paths lie in a container's file
  system (systemd-nspawn, LXC, Docker layers); the first path outside produces a second report, rated normally.
- `known_shell` (compromise check): a plain `.html`/`.htm` page that only names a web shell (a guide, documentation) is no
  finding. Still checked in full: pages with any `<?` (except `<?xml version`), names with another executable extension
  (`x.php.html`), folders whose `.htaccess` mentions php together with htm/html (whole file, also multi-line blocks), and every
  case that cannot be judged (`.htaccess` over 64 KB, a link, unreadable). Handler settings of the web server or PHP-FPM
  configuration are not evaluated. The title of the finding now follows the pattern (web shell, not "skimmer").
- Debug/administration pages: Laravel Horizon and Telescope are recognised at the start of the path or under a short prefix with
  a known dashboard path (`/admin/horizon`), no longer in any content page that happens to contain the word.
- `history_tampered`: only a command made entirely of `echo`/`printf`/`grep`/`egrep`/`fgrep` that names the history patterns inside
  quotes (a check that searches the history) is no tampering. Any redirect, pipe, chaining with `&`/`&&`/`||`, command or
  process substitution, backtick, `$'..'` quoting, `eval`, `source`, `. file`, or another program among the commands keeps the
  full detection (when in doubt it is reported); quoted `history -c` / `HISTFILE=/dev/null` text handed on to a shell is
  recognised as well, and so are `\history -c`, `h""istory -c`. The patterns now also match right after a quote character, so
  rare commands that carry the words inside quotes (`git commit -m "history -c ..."`, `psql -c "... unset HISTFILE"`) are
  reported (medium, once per kind).
- Kernel modules: live patch modules of an installed client (Canonical Livepatch `lkp_*` for the running kernel, kpatch with its
  client) that are registered under `/sys/kernel/livepatch/` are not "unknown modules" any more but listed for confirmation; a
  module that only looks like one stays unknown.
- `web_user_recon`: a discovery command run after an SSH login and `su`/`sudo` to the web account is rated medium (before:
  high) only when `sshd` and `su`/`sudo` stand in the `trusted_chain` as system programs (a forged ancestor is `?name` and does not
  count; the interactive shells between them are `?bash` in every real chain and do not matter); with a web server or PHP in
  the chain it stays high.
- Mounted AppImages: files inside a really mounted AppImage (FUSE mount under `/tmp/.mount_*`) are not "executable in a
  temporary folder" findings, if a process runs from that mount, started by the user the mount belongs to, and the file is not
  setuid/setgid.
- `system_user_shell`: a system account with locked password and no home folder is low (the detail names the password state).
- Exposure check: for a file found in the web root the answer size is compared with the file size. Under 1 % of a file over
  64 KB and under 32 KB served is a stand-in page (no finding) only when the website has answered other addresses with a page of
  the same size before (its fallback page); otherwise, and for 1-50 %, it is reported one level lower with a note. The
  severity is part of the de-duplication, so a complete download after a partial one is reported again. New optional
  `outside_probe_ips` in agent.toml (IPv4-mapped IPv6 forms are the same address): requests from these addresses to the check's
  own paths count as the operator's check even when the access log has no User-Agent.
- Gaps (hints, category hardening, never alerts): `web_dir_world_writable` (web root or the folder above it writable for
  everyone: web root high, folder above medium; a web root with the sticky bit set is a separate low hint), `hint_container_image_old` (image of a running container
  older than a year).
- The compromise check report carries the planted and current SHA-256 of every decoy file (`stats.decoys`); a changed decoy
  is medium, a missing one low. The agent's own read is not reported as a decoy read.
- A deploy window no longer lowers web shell, YARA and malware-hash findings (they were rated one level lower). The text names
  who opened the window (account, SSH address if any).
- Detections of process starts carry the container they ran in as one extra detail line `Container: docker:<12 hex>` (also
  `k8s:`, `podman:`, `containerd-<namespace>:`), read from the command line of a `containerd-shim*`/`runc`/`crun`/`conmon` already
  in the process chain (`-id`/`--cid`, exactly 64 lower-case hex digits; only 12 are shown). Only when such a runtime is in the
  chain, only at detection time, no new field; the container name is not known to the agent and is not shown. Without a
  runtime link (container already gone) nothing is added. Title, rating and the rest of the text are unchanged. The runtime
  program must lie in a system path (`/usr/...`, `/opt`, `/snap`, k3s data folder) and carry its name; `conmon` is named `podman:`
  or `crio:` only when its arguments say so, otherwise `container:`. A `Container:` line inside a command line is changed to
  `Container (text):` and control characters in the text become spaces. This is a hint, not proof: someone who controls a
  system-path runtime program can still influence it.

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
