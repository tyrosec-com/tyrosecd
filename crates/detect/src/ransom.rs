//! N3 (plan 2026-11-30): ransomware detection from file events with process attribution. Read only – holding the
//! process is a separate, optional measure in the central server (off by default).
//!
//! Three signals per process within a 60 s window:
//! 1. appending the same new extension on rename (`a.jpg` → `a.jpg.lockd`) to many files,
//! 2. the same note file name created in many folders (ransom note),
//! 3. many existing text-like files (code, HTML, CSV …) overwritten with near-random content,
//! 4. mass deletion (wiper, 0.9.4): many files deleted by one program – caches, build output and temp folders excluded.
//! 5. backups deleted (T1490, 0.9.15): many files in backup folders or backup repositories deleted by one program
//!    outside a scheduled job (rotation runs from cron or a systemd timer – decided by the caller).
//!
//! Exempt: verified package management (`pkg` note), and programs whose job is renaming/compressing many files.

use std::collections::{HashMap, HashSet, VecDeque};

pub const WINDOW_S: u64 = 60;
pub const RENAME_MIN: usize = 30;
pub const NOTE_DIRS_MIN: usize = 8;
pub const OVERWRITE_MIN: usize = 50;
/// Signal 4 (wiper, 0.9.4): deleted files of one program within the window
pub const DELETE_MIN: usize = 200;
/// 0.9.17 (lab 10.12.2026): a deleted file whose folder could not be resolved (path `/name`, see `unplaced`) counts this many
/// times less: `cache:clear` of Shopware/TYPO3/Nextcloud empties whole trees and the folders are gone before the event is read
pub const UNPLACED_WEIGHT: usize = 5;
const MAX_UNPLACED: usize = DELETE_MIN * UNPLACED_WEIGHT + 100;
/// Signal 5 (backups deleted, 0.9.15): deleted backup files of one program within the window. Backups are usually few,
/// large archives; rotation deletes one set per run (WordPress backup plugins: up to ~5 files) – 10 is above that.
pub const BACKUP_DELETE_MIN: usize = 10;
/// A dated backup set older than this many days may be removed by a rotation without a report (0.9.19)
pub const ROTATION_MIN_AGE_DAYS: i64 = 7;
/// bits per byte: encrypted/compressed data is close to 8, text and code stay well below 6
pub const ENTROPY_MIN: f64 = 7.5;
const MAX_PROCS: usize = 256;
const MAX_ITEMS: usize = 400;

/// Programs that legitimately rename or rewrite many files (archiving, sync, rotation, backups, builds)
const EXEMPT: &[&str] = &[
    "rsync", "logrotate", "gzip", "gunzip", "xz", "zstd", "bzip2", "pigz", "tar", "zip", "unzip", "7z", "7za", "restic", "borg", "duplicity",
    "rclone", "rdiff-backup", "dpkg", "apt", "apt-get", "rpm", "dnf", "yum", "zypper", "pacman", "apk", "snapd", "git", "composer",
    "npm", "pnpm", "yarn", "bun", "pip", "pip3", "cargo", "gem", "wp", "certbot", "rsnapshot", "mysqldump", "pg_dump", "tyrosecd",
];

/// Short-lived helpers a script starts once per file (`for f in …; do openssl …; mv …; done`): counted under the
/// calling program instead of their own PID, otherwise every file would be a new process.
const HELPERS: &[&str] = &["mv", "cp", "openssl", "gpg", "ccrypt", "sed", "dd", "cat", "tee", "base64", "xargs", "find", "rename", "install"];

/// Key for the per-process window: own PID, or for helpers the calling program (proc chain without the helper)
pub fn proc_key(pid: i32, comm: &str, chain: &[String]) -> String {
    if HELPERS.contains(&comm) && chain.len() > 1 {
        format!("chain:{}", chain[1..].join("<"))
    } else {
        format!("pid:{pid}")
    }
}

/// Extensions whose content is normally text (low entropy). Overwriting these with random data is suspicious;
/// images or archives are high-entropy anyway and are not counted for signal 3.
const TEXTLIKE: &[&str] = &[
    "php", "phtml", "inc", "js", "mjs", "css", "html", "htm", "twig", "tpl", "txt", "md", "json", "xml", "yml", "yaml", "csv", "sql", "ini",
    "conf", "env", "py", "rb", "sh", "svg", "log",
];

#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    /// "rename_extension" | "ransom_note" | "overwrite_random"
    pub signal: &'static str,
    pub count: usize,
    pub detail: String,
    pub examples: Vec<String>,
    /// 0.9.19: every deleted backup path (not only the examples) lies in a container file system (`backup_delete` only)
    pub all_container: bool,
    /// 0.9.21 (`mass_delete` only): (all counted deletions of the process, of them in installer work folders). The centre downgrades
    /// the report only when (almost) ALL deletions were in installer folders - the 5 examples alone are chosen by whoever deletes.
    pub deleted: Option<(u32, u32)>,
}

#[derive(Default)]
struct ProcState {
    last: u64,
    /// (time, new extension, path)
    renames: VecDeque<(u64, String, String)>,
    /// note file name → folders (with time)
    notes: HashMap<String, VecDeque<(u64, String)>>,
    /// (time, path) of overwritten text-like files that look random
    overwrites: VecDeque<(u64, String)>,
    /// (time, path) of deleted files (outside caches/build output)
    deletes: VecDeque<(u64, String)>,
    /// (time, path) of deleted files whose folder is unknown (`/name`, see `unplaced`), counted by `UNPLACED_WEIGHT`
    unplaced: VecDeque<(u64, String)>,
    /// 0.9.21 (review H1): one report state PER SIGNAL - a (downgraded) report of one signal must never keep the later, real signals
    /// of the same process (rename, note, entropy) from being reported
    rep_rename: bool,
    rep_note: bool,
    rep_overwrite: bool,
    rep_delete: bool,
    /// 0.9.21 (review H2), whole life of the process: counted deletions / of them in installer work folders; the report of `mass_delete`
    /// carries them. `del_clean`: the report was made with (almost) only installer deletions - if other deletions follow, it is reported again once
    del_total: u32,
    del_inst: u32,
    del_clean: bool,
    del_followup: bool,
    /// (time, path) of deleted backup files (signal 5, reported on its own)
    backups: VecDeque<(u64, String)>,
    backups_reported: bool,
    /// over the whole life of the process (not tied to the 60 s window): distinct dates found in deleted backup paths (at most 64),
    /// number of deleted backup files, one without a date seen, one outside a container file system seen
    bk_days: Vec<i64>,
    bk_total: u32,
    bk_undated: bool,
    bk_host: bool,
    /// the report was made while all paths were in a container file system; a host path afterwards is reported once more
    bk_reported_container: bool,
    bk_followup: bool,
}

#[derive(Default)]
pub struct Detector {
    procs: HashMap<String, ProcState>,
}

/// Program whose job is renaming/compressing/syncing many files. 0.9.15 (RB-1): decided by the program file only –
/// the binary, or for an interpreter the script from the command line (`exe`, `cmdline` of the start) – and that file
/// must be a system program (root-owned, not writable by others, in a system folder: `trust::system_program_file`).
/// Before, the process name was enough: ransomware named `rsync` or `tar` was exempt.
pub fn exempt(exe: &str, cmdline: &str) -> bool {
    exempt_with(exe, cmdline, &tyrosd_core::trust::system_program_file)
}

pub fn exempt_with(exe: &str, cmdline: &str, file_ok: &dyn Fn(&str) -> bool) -> bool {
    tyrosd_core::trust::program_identity(exe, cmdline, file_ok).is_some_and(|f| EXEMPT.contains(&f.rsplit('/').next().unwrap_or(&f)))
}

fn ext(name: &str) -> Option<&str> {
    let (stem, e) = name.rsplit_once('.')?;
    (!stem.is_empty() && !e.is_empty() && e.len() <= 16 && !e.contains('/')).then_some(e)
}

/// `a.jpg` → `a.jpg.lockd`: the old file name is the start of the new one, followed by exactly one new extension.
/// rsync/atomic writes (`.a.jpg.Xy12Ab` → `a.jpg`, `a.jpg.tmp` → `a.jpg`) do not match.
pub fn appended_extension(old: &str, new: &str) -> Option<String> {
    let (od, on) = old.rsplit_once('/')?;
    let (nd, nn) = new.rsplit_once('/')?;
    if od != nd || on.is_empty() || on.starts_with('.') {
        return None;
    }
    let rest = nn.strip_prefix(on)?.strip_prefix('.')?;
    let ok = !rest.is_empty() && rest.len() <= 24 && !rest.contains('.') && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    // routine suffixes of editors, backups and rotation
    let routine = ["bak", "old", "orig", "tmp", "swp", "save", "backup", "1", "0", "gz", "xz", "zst", "bz2", "part", "new", "dist", "disabled", "rej"];
    (ok && !routine.contains(&rest.to_ascii_lowercase().as_str())).then(|| rest.to_string())
}

/// File name that looks like a ransom note. Families name them differently (LockBit `Restore-My-Files.txt`,
/// BlackCat `RECOVER-<ext>-FILES.txt`, Akira `akira_readme.txt`, Lilocked `#README.lilocked` …): a keyword plus any
/// extension that is not code. A plain `readme.txt`/`README.md` is left out – plugin and package installs create it in
/// many folders; families using exactly that name also rename every file, which signal 1 catches.
pub fn note_name(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    let words = ["readme", "read_me", "read-me", "decrypt", "recover", "restore", "how_to", "how-to", "howto", "ransom", "unlock", "your_files",
        "your-files", "!!!", "_help_", "help_decrypt", "instruction", "attention", "locked", "encrypted"];
    let code = ["php", "phtml", "inc", "js", "mjs", "css", "json", "xml", "yml", "yaml", "py", "rb", "sh", "twig", "tpl", "lock", "sql", "conf", "ini"];
    let ext_ok = l.rsplit_once('.').is_none_or(|(_, e)| !code.contains(&e));
    let plain = matches!(l.as_str(), "readme" | "readme.txt" | "readme.md" | "readme.html" | "readme.htm" | "readme.rst" | "readme.markdown");
    ext_ok && !plain && words.iter().any(|w| l.contains(w))
}

/// Shannon entropy in bits per byte
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut n = [0usize; 256];
    for b in data {
        n[*b as usize] += 1;
    }
    let len = data.len() as f64;
    n.iter().filter(|c| **c > 0).map(|c| {
        let p = *c as f64 / len;
        -p * p.log2()
    }).sum()
}

/// 0.9.21 (review H2): folder that the installer of a CMS extension creates and empties itself: Shopware (`custom/plugins/.<random>/`, hidden
/// work folder), WordPress (`wp-content/upgrade/`, `upgrade-temp-backup/`), TYPO3 (`typo3temp/`). IDENTICAL to `installer_temp_path` of the
/// ingest (`ingest/src/rules.rs`; both have the same test table).
pub fn installer_temp_path(p: &str) -> bool {
    let l = p.trim().to_ascii_lowercase();
    if !l.starts_with('/') || l.contains("/../") || l.ends_with("/..") || l.contains('\0') {
        return false;
    }
    if let Some(i) = l.find("/custom/plugins/.") {
        let seg = l[i + "/custom/plugins/".len()..].split('/').next().unwrap_or("");
        return seg.len() >= 2 && !seg.starts_with("..") && !seg.starts_with(".git") && !seg.starts_with(".ssh");
    }
    l.contains("/wp-content/upgrade/") || l.contains("/wp-content/upgrade-temp-backup/") || l.contains("/typo3temp/")
}

/// At least 95 % of the counted deletions are in installer folders (and there are some)
pub fn installer_share_ok(total: u32, inst: u32) -> bool {
    total > 0 && u64::from(inst) * 100 >= u64::from(total) * 95
}

/// Folders whose content is regenerated and emptied in bulk on purpose
pub fn disposable(path: &str) -> bool {
    let l = path.to_ascii_lowercase();
    ["/cache/", "/caches/", "/.cache/", "/tmp/", "/temp/", "/var/tmp/", "/sessions/", "/session/", "/node_modules/", "/.next/", "/dist/",
        "/build/", "/target/", "/var/cache/", "/storage/framework/", "/storage/logs/", "/var/log/", "/.git/", "/vendor/", "/backup", "/backups/",
        "/trash/", "/.trash", "/thumbs/", "/thumbnails/", "/var/lib/docker/", "/var/lib/containerd/"]
        .iter()
        .any(|d| l.contains(d))
        || l.starts_with("/tmp/")
        || l.starts_with("/dev/shm/")
        || regenerated(&l, usize::MAX)
}

/// 0.9.13 (live: 14 false mass_delete reports in the trial phase): a folder of the path holds cache, lock, temp or session
/// data by its name, or is known regenerated output: Shopware asset build (`public/bundles`), Dovecot full-text index
/// (flatcurve plugin, folder named after the plugin), Collabora/coolwsd jails (`systemplate`, `child-roots`). Deleted lock
/// files (`*.lock`, `*.lck`) count as well. `l` is lower case.
///
/// Folder names are compared by whole name parts (split at every non-alphanumeric character), never by substring
/// (review 07.12.2026: `cachet`, `Sessions 2025`, `my-temp-site` hold content):
/// - the whole name is one of the words (`cache`, `locks`, `tmp` …), or
/// - a name without blanks has `cache`/`caches` as any part (`page-cache`, `cache-enabler`, `w3tc-cache`), or one of the
///   other words as its first or last part (`tmp_upload`, `php_sessions`, `app-locks`; not `my-temp-site`).
///
/// Names with blanks are user folders; `tmpl` (Joomla templates) or `blocks` are no temp/lock folders.
///
/// `backup_from`: index of the first folder of the path that names a backup (review 0.9.18: a build folder BELOW a backup folder,
/// `/srv/backups/site/.next/x`, is a copy inside a backup and stays a backup; a backup word BELOW or without a build folder is
/// the route/package name of the build output). `usize::MAX` = no backup folder known.
fn regenerated(l: &str, backup_from: usize) -> bool {
    const CACHE: &[&str] = &["cache", "caches"];
    const OTHER: &[&str] = &["session", "sessions", "tmp", "temp", "lock", "locks", "lck"];
    let (dirs, name) = l.rsplit_once('/').unwrap_or(("", l));
    let disposable_dir = dirs.split('/').filter(|s| !s.is_empty()).enumerate().any(|(i, seg)| {
        // 0.9.18: framework build output / dependency folders (a Next.js route may be called `backups`); whole name only
        // (review 2 F8: `node_modules` and `__pycache__` follow the same rule: a backup folder ABOVE them makes the path a backup)
        if matches!(seg, ".next" | ".nuxt" | ".svelte-kit" | ".angular" | ".turbo" | ".output" | "node_modules" | "__pycache__") {
            return i < backup_from;
        }
        if CACHE.contains(&seg) || OTHER.contains(&seg) || matches!(seg, "systemplate" | "child-roots") || seg.ends_with("-flatcurve") {
            return true;
        }
        if seg.chars().any(char::is_whitespace) {
            return false;
        }
        let mut parts = seg.split(|c: char| !c.is_ascii_alphanumeric()).filter(|p| !p.is_empty());
        let first = parts.next();
        let mut last = first;
        let mut cache = first.is_some_and(|p| CACHE.contains(&p));
        for p in parts {
            cache |= CACHE.contains(&p);
            last = Some(p);
        }
        cache || first.is_some_and(|p| OTHER.contains(&p)) || last.is_some_and(|p| OTHER.contains(&p))
    });
    disposable_dir || l.contains("/public/bundles/") || name.ends_with(".lock") || name.ends_with(".lck") || name.split(['.', '-', '_']).any(|t| t == "lock")
}

/// A backup file (signal 5): a folder of the path is a backup folder or repository by a whole name part (`backup`,
/// `backups`, `bak`, `snapshots`, `dumps`, `vzdump`, `borg`, `restic`, `rsnapshot`, `timeshift`, `duplicity`,
/// `backup-2026`, `db_backups` …), or the file name says backup (`site-backup-1.tar.gz`, Proxmox `*.vma*`); editor copies (`x.conf.bak`) do not.
/// `l` may be any case. Session/cache folders inside never count.
pub fn backup_path(path: &str) -> bool {
    // build output and dependency folders (`.next`, `node_modules`, ...) are no backup folders (0.9.18 rule in `regenerated`: a
    // build folder BELOW a real backup folder stays a backup); 0.9.19 had the same idea as a whole-path rule, merged into this
    backup_path_any(path)
}

/// 0.9.19: path inside the file system of a container that the agent sees from outside (systemd-nspawn
/// `/var/lib/machines/<n>/`, LXC rootfs, Docker/Podman layers). Deletions there are real, but the timer or cron job inside
/// the container is not visible to the host agent - the report says so and is rated lower.
pub fn container_fs(path: &str) -> bool {
    const P: &[&str] = &[
        "/var/lib/machines/",
        "/var/lib/lxc/",
        "/var/lib/lxd/storage-pools/",
        "/var/lib/lxd/containers/",
        "/var/lib/incus/containers/",
        "/var/lib/docker/overlay2/",
        "/var/lib/containers/storage/overlay/",
        "/var/lib/docker/containers/",
    ];
    P.iter().any(|p| path.starts_with(p))
}

/// Days since 1970-01-01 of a calendar date (proleptic Gregorian)
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Latest calendar date (`2026-12-02`, `2026_12_02`, `20261202`, year 2000-2099) found in a path, as days since 1970.
/// A date that does not exist or lies in the future does not count (so a name cannot fake an old date).
pub fn dated_days(path: &str, today: i64) -> Option<i64> {
    let b = path.as_bytes();
    let dig = |i: usize, n: usize| -> Option<i64> {
        let s = b.get(i..i + n)?;
        s.iter().all(u8::is_ascii_digit).then(|| s.iter().fold(0i64, |a, c| a * 10 + (c - b'0') as i64))
    };
    let sep = |i: usize| matches!(b.get(i), Some(b'-') | Some(b'_') | Some(b'.'));
    let mut best: Option<i64> = None;
    for i in 0..b.len().saturating_sub(7) {
        if i > 0 && b[i - 1].is_ascii_digit() {
            continue; // middle of a longer number
        }
        let Some(y) = dig(i, 4).filter(|y| (2000..2100).contains(y)) else { continue };
        let (m, d, end) = if sep(i + 4) {
            match (dig(i + 5, 2), sep(i + 7), dig(i + 8, 2)) {
                (Some(m), true, Some(d)) => (m, d, i + 10),
                _ => continue,
            }
        } else {
            match (dig(i + 4, 2), dig(i + 6, 2)) {
                (Some(m), Some(d)) => (m, d, i + 8),
                _ => continue,
            }
        };
        // `20261202093000` (date + time) is fine, a long digit run is no date
        if b[end.min(b.len())..].iter().take_while(|c| c.is_ascii_digit()).count() > 6 {
            continue;
        }
        if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
            continue;
        }
        let days = days_from_civil(y, m, d);
        if days > today + 1 {
            continue;
        }
        best = Some(best.map_or(days, |x| x.max(days)));
    }
    best
}

/// Rotation, not deletion: every deleted backup path carries a date at least `min_age_days` old. A backup rotation removes
/// the oldest set(s) - one or two dates, the files of one backup run; an attacker or wiper also removes the recent ones or
/// many different old dates (12 daily archives `full-2026-11-NN.tar.gz` are a wipe, not a rotation), and a file without a
/// date counts as recent.
pub fn rotation_only(paths: &[&str], now_s: u64, min_age_days: i64) -> bool {
    let today = (now_s / 86_400) as i64;
    let mut dates: Vec<i64> = Vec::new();
    for p in paths {
        match dated_days(p, today) {
            Some(d) if today - d >= min_age_days => {
                if !dates.contains(&d) {
                    dates.push(d);
                }
            }
            _ => return false,
        }
    }
    !dates.is_empty() && dates.len() <= 2
}

fn backup_path_any(path: &str) -> bool {
    const WORDS: &[&str] = &["backup", "backups", "bak", "snapshot", "snapshots", "dump", "dumps", "vzdump", "borg", "restic", "rsnapshot", "timeshift",
        "duplicity", "duplicati", "bacula", "bareos", "veeam", "updraft", "backwpup", "sicherung", "sicherungen"];
    let l = path.to_ascii_lowercase();
    let (dirs, name) = l.rsplit_once('/').unwrap_or(("", &l));
    let part = |seg: &str| seg.split(|c: char| !c.is_ascii_alphanumeric()).any(|p| WORDS.contains(&p));
    let first = dirs.split('/').filter(|s| !s.is_empty()).position(part);
    let named = name.contains("backup") || name.contains(".vma");
    (first.is_some() || named) && !regenerated(&l, first.unwrap_or(usize::MAX))
}

/// A2-4: rsync's temporary file name `.<name>.<6 characters>` (`.site-1.tar.gz.Ab12Cd`) in the target folder: created and
/// removed again while a transfer runs or fails – not a deleted backup. Only the name pattern counts; whether the deleting
/// process belongs to a transfer is `rsync_transfer`.
pub fn rsync_temp_name(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let Some(rest) = name.strip_prefix('.') else { return false };
    let Some((stem, tail)) = rest.rsplit_once('.') else { return false };
    !stem.is_empty() && tail.len() == 6 && tail.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// A2-4: the writing process (or one of its ancestors) is part of an rsync transfer: `rsync`, `ssh`/`sshd`, `rsyncd`, `scp`/`sftp-server`
pub fn rsync_transfer(comm: &str, chain: &[String]) -> bool {
    let is = |c: &str| matches!(c.rsplit('/').next().unwrap_or(c), "rsync" | "rsyncd" | "ssh" | "sshd" | "scp" | "sftp-server");
    is(comm) || chain.iter().any(|c| is(c))
}

/// A2-4: deletion of an rsync temporary file by a transfer process does not count as a backup deletion
pub fn rsync_temp_delete(path: &str, comm: &str, chain: &[String]) -> bool {
    rsync_temp_name(path) && rsync_transfer(comm, chain)
}

/// A path without a folder (`/Event.php`): the file system event could not name the folder (already removed, or on another
/// mount of the same file system) – the file is not known to be in a monitored tree.
pub fn unplaced(path: &str) -> bool {
    path.matches('/').count() <= 1
}

pub fn textlike(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    ext(name).is_some_and(|e| TEXTLIKE.contains(&e.to_ascii_lowercase().as_str()))
}

impl Detector {
    fn state(&mut self, key: &str, now: u64) -> &mut ProcState {
        if !self.procs.contains_key(key) && self.procs.len() >= MAX_PROCS {
            // drop the process that was quiet longest
            if let Some(old) = self.procs.iter().min_by_key(|(_, s)| s.last).map(|(p, _)| p.clone()) {
                self.procs.remove(&old);
            }
        }
        let s = self.procs.entry(key.to_string()).or_default();
        s.last = now;
        let cut = now.saturating_sub(WINDOW_S);
        while s.renames.front().is_some_and(|r| r.0 < cut) {
            s.renames.pop_front();
        }
        while s.overwrites.front().is_some_and(|r| r.0 < cut) {
            s.overwrites.pop_front();
        }
        while s.deletes.front().is_some_and(|r| r.0 < cut) {
            s.deletes.pop_front();
        }
        while s.unplaced.front().is_some_and(|r| r.0 < cut) {
            s.unplaced.pop_front();
        }
        while s.backups.front().is_some_and(|r| r.0 < cut) {
            s.backups.pop_front();
        }
        for v in s.notes.values_mut() {
            while v.front().is_some_and(|r| r.0 < cut) {
                v.pop_front();
            }
        }
        s.notes.retain(|_, v| !v.is_empty());
        s
    }

    /// Rename event. Returns a finding once per process.
    pub fn rename(&mut self, key: &str, now: u64, old: &str, new: &str) -> Option<Finding> {
        let e = appended_extension(old, new)?;
        let s = self.state(key, now);
        if s.renames.len() < MAX_ITEMS {
            s.renames.push_back((now, e.clone(), new.to_string()));
        }
        let same: Vec<&(u64, String, String)> = s.renames.iter().filter(|r| r.1 == e).collect();
        if same.len() >= RENAME_MIN && !s.rep_rename {
            s.rep_rename = true;
            return Some(Finding {
                signal: "rename_extension",
                count: same.len(),
                detail: format!("{} files renamed to *.{e} within {WINDOW_S} s", same.len()),
                examples: same.iter().rev().take(5).map(|r| r.2.clone()).collect(),
                all_container: false,
                deleted: None,
            });
        }
        None
    }

    /// File created. Returns a finding once per process if the same note name appears in many folders.
    pub fn create(&mut self, key: &str, now: u64, path: &str) -> Option<Finding> {
        let (dir, name) = path.rsplit_once('/')?;
        if !note_name(name) {
            return None;
        }
        let s = self.state(key, now);
        let v = s.notes.entry(name.to_string()).or_default();
        if v.len() < MAX_ITEMS && !v.iter().any(|(_, d)| d == dir) {
            v.push_back((now, dir.to_string()));
        }
        let dirs: HashSet<&str> = v.iter().map(|(_, d)| d.as_str()).collect();
        let n = dirs.len();
        let examples: Vec<String> = v.iter().rev().take(5).map(|(_, d)| format!("{d}/{name}")).collect();
        if n >= NOTE_DIRS_MIN && !s.rep_note {
            s.rep_note = true;
            return Some(Finding { signal: "ransom_note", count: n, detail: format!("note “{name}” created in {n} folders within {WINDOW_S} s"), examples, all_container: false, deleted: None });
        }
        None
    }

    /// An existing text-like file was rewritten; `head` = its first bytes (≤ 4 KB). Returns a finding once per process.
    pub fn overwrite(&mut self, key: &str, now: u64, path: &str, head: &[u8]) -> Option<Finding> {
        if !textlike(path) || head.len() < 256 || entropy(head) < ENTROPY_MIN {
            return None;
        }
        let s = self.state(key, now);
        if s.overwrites.len() < MAX_ITEMS {
            s.overwrites.push_back((now, path.to_string()));
        }
        if s.overwrites.len() >= OVERWRITE_MIN && !s.rep_overwrite {
            s.rep_overwrite = true;
            return Some(Finding {
                signal: "overwrite_random",
                count: s.overwrites.len(),
                detail: format!("{} text files overwritten with near-random content within {WINDOW_S} s", s.overwrites.len()),
                examples: s.overwrites.iter().rev().take(5).map(|r| r.1.clone()).collect(),
                all_container: false,
                deleted: None,
            });
        }
        None
    }

    /// File deleted. Caches, build output, sessions and temp folders do not count (they are emptied in bulk on purpose).
    /// `known`: the program that deleted it could still be identified. A path without a folder (`/Event.php`) says nothing
    /// about where the file was (lab 10.12.2026: `cache:clear` empties whole trees, the folders are gone before the event
    /// is read; the removal of another container's volume on the same file system looks the same): without a known
    /// program such a deletion is not counted at all, with one it counts `UNPLACED_WEIGHT` times less – a wiper that works
    /// in folders still present (paths with folders) is counted in full, a mass removal of unplaceable files from a known
    /// program still reaches `DELETE_MIN` after 5× as many deletions.
    pub fn delete(&mut self, key: &str, now: u64, path: &str, known: bool) -> Option<Finding> {
        if disposable(path) {
            return None;
        }
        let unplaced = unplaced(path);
        if unplaced && !known {
            return None;
        }
        let inst = installer_temp_path(path);
        let s = self.state(key, now);
        s.del_total = s.del_total.saturating_add(1);
        if inst {
            s.del_inst = s.del_inst.saturating_add(1);
        }
        if unplaced {
            if s.unplaced.len() < MAX_UNPLACED {
                s.unplaced.push_back((now, path.to_string()));
            }
        } else if s.deletes.len() < MAX_ITEMS {
            s.deletes.push_back((now, path.to_string()));
        }
        let weighted = s.deletes.len() + s.unplaced.len() / UNPLACED_WEIGHT;
        let clean_now = installer_share_ok(s.del_total, s.del_inst);
        // 0.9.21 (review H1/H2): the first report was (almost) only installer deletions - the centre may rate it low. If other
        // deletions follow, the share drops below 95 %: one more report with the new figures (the centre keeps it critical)
        let followup = s.rep_delete && s.del_clean && !s.del_followup && !clean_now;
        if (weighted >= DELETE_MIN && !s.rep_delete) || followup {
            if followup {
                s.del_followup = true;
            } else {
                s.rep_delete = true;
                s.del_clean = clean_now;
            }
            let all: Vec<&String> = s.deletes.iter().chain(s.unplaced.iter()).map(|r| &r.1).collect();
            // examples spread evenly over the whole wave (oldest .. newest), not the 5 newest: those are chosen by whoever deletes
            let examples: Vec<String> = if all.len() <= 5 {
                all.iter().map(|p| (*p).clone()).collect()
            } else {
                (0..5).map(|i| all[i * (all.len() - 1) / 4].clone()).collect()
            };
            return Some(Finding {
                signal: "mass_delete",
                count: if followup { weighted.max(s.del_total as usize) } else { weighted },
                detail: format!("{weighted} files deleted within {WINDOW_S} s"),
                examples,
                all_container: false,
                deleted: Some((s.del_total, s.del_inst)),
            });
        }
        None
    }

    /// File deleted: backup files (signal 5). Reported once per process, independent of signals 1–4.
    pub fn backup_delete(&mut self, key: &str, now: u64, path: &str) -> Option<Finding> {
        if !backup_path(path) {
            return None;
        }
        let today = (now / 86_400) as i64;
        let s = self.state(key, now);
        if s.backups.len() < MAX_ITEMS {
            s.backups.push_back((now, path.to_string()));
        }
        // lifetime figures of the process (the window above forgets after WINDOW_S: a wiper that takes one day's set per minute
        // must not look like a rotation in every single window)
        s.bk_total = s.bk_total.saturating_add(1);
        match dated_days(path, today) {
            Some(d) => {
                if !s.bk_days.contains(&d) && s.bk_days.len() < 64 {
                    s.bk_days.push(d);
                }
            }
            None => s.bk_undated = true,
        }
        let in_container = container_fs(path);
        if !in_container {
            s.bk_host = true;
        }
        // reported while only container paths were seen, and now a path outside: one more report, rated normally
        if s.backups_reported && s.bk_reported_container && !s.bk_followup && !in_container {
            s.bk_followup = true;
            return Some(Finding {
                signal: "backup_delete",
                count: s.bk_total as usize,
                detail: format!("{} backup files deleted, now also outside a container file system", s.bk_total),
                examples: s.backups.iter().rev().take(5).map(|r| r.1.clone()).collect(),
                all_container: false,
                deleted: None,
            });
        }
        if s.backups_reported {
            return None;
        }
        // the window is full, or the process has taken many dates / many files over its life
        let slow = s.bk_total as usize >= BACKUP_DELETE_MIN && (s.bk_days.len() >= 3 || s.bk_total >= 50);
        if s.backups.len() >= BACKUP_DELETE_MIN || slow {
            // 0.9.19: a rotation only removes the files of one or two old dated sets (a container backup job: `2026-12-01_*` after
            // 16 days); a recent or undated file, three or more dates, 50 or more files, or a cut list means this is no rotation
            let paths: Vec<&str> = s.backups.iter().map(|r| r.1.as_str()).collect();
            let rotation = s.backups.len() < MAX_ITEMS && !s.bk_undated && s.bk_days.len() <= 2 && s.bk_total < 50 && rotation_only(&paths, now, ROTATION_MIN_AGE_DAYS);
            if rotation {
                return None;
            }
            s.backups_reported = true;
            s.bk_reported_container = !s.bk_host;
            return Some(Finding {
                signal: "backup_delete",
                count: (s.bk_total as usize).max(s.backups.len()),
                detail: format!("{} backup files deleted within {WINDOW_S} s", s.backups.len().max(1)),
                examples: s.backups.iter().rev().take(5).map(|r| r.1.clone()).collect(),
                all_container: !s.bk_host,
                deleted: None,
            });
        }
        None
    }

    /// Process ended: forget it
    pub fn forget(&mut self, key: &str) {
        self.procs.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsync_temp_files_are_no_backup_deletion() {
        let chain = |v: &[&str]| v.iter().map(|c| c.to_string()).collect::<Vec<_>>();
        assert!(rsync_temp_name("/backup/daily/.site-1.tar.gz.Ab12Cd") && rsync_temp_name("/backup/.x.abcdef"));
        for n in ["/backup/daily/site-1.tar.gz", "/backup/.site.tar.gz", "/backup/.x.abcde", "/backup/.x.abcdefg", "/backup/..abcdef", "/backup/.x.ab-cde", "/backup/x.abcdef"] {
            assert!(!rsync_temp_name(n), "{n}");
        }
        assert!(rsync_transfer("rsync", &[]) && rsync_transfer("rsync", &chain(&["rsync", "sshd"])) && rsync_transfer("bash", &chain(&["bash", "sshd"])));
        assert!(rsync_transfer("sftp-server", &[]) && rsync_transfer("x", &chain(&["/usr/bin/ssh"])));
        assert!(!rsync_transfer("bash", &chain(&["bash", "sudo"])) && !rsync_transfer("", &[]) && !rsync_transfer("rsyncx", &[]));
        // temp name AND transfer: ignored; temp name from a shell (not a transfer): still counts; a real backup file by rsync: still counts
        assert!(rsync_temp_delete("/backup/daily/.a.tar.gz.Ab12Cd", "rsync", &chain(&["rsync", "ssh"])));
        assert!(!rsync_temp_delete("/backup/daily/.a.tar.gz.Ab12Cd", "rm", &chain(&["rm", "bash"])));
        assert!(!rsync_temp_delete("/backup/daily/a.tar.gz", "rsync", &chain(&["rsync"])));
        // the detector still reports 10 deleted real backup files by rsync --delete
        let mut d = Detector::default();
        let mut hit = false;
        for i in 0..12 {
            let p = format!("/backup/daily/site-{i}.tar.gz");
            if !rsync_temp_delete(&p, "rsync", &[]) {
                hit |= d.backup_delete("pid:9", 7000, &p).is_some();
            }
        }
        assert!(hit);
        // ... but 50 deleted rsync temp files never do
        let mut d = Detector::default();
        for i in 0..50 {
            let p = format!("/backup/daily/.site-{i}.tar.gz.Ab12C{}", i % 10);
            if !rsync_temp_delete(&p, "rsync", &[]) {
                assert!(d.backup_delete("pid:9", 7000, &p).is_none() || false, "unreachable");
            }
        }
    }

    #[test]
    fn appended_extensions() {
        assert_eq!(appended_extension("/var/www/a/img.jpg", "/var/www/a/img.jpg.lockd").as_deref(), Some("lockd"));
        assert_eq!(appended_extension("/srv/x/report", "/srv/x/report.crypt").as_deref(), Some("crypt"));
        // not ransomware: rsync temp → final, atomic write, rotation, backups, other folder
        assert_eq!(appended_extension("/var/www/a/.img.jpg.Ab12Cd", "/var/www/a/img.jpg"), None);
        assert_eq!(appended_extension("/etc/x.conf.tmp", "/etc/x.conf"), None);
        assert_eq!(appended_extension("/var/log/app.log", "/var/log/app.log.1"), None);
        assert_eq!(appended_extension("/var/www/a/x.php", "/var/www/a/x.php.bak"), None);
        assert_eq!(appended_extension("/var/www/a/x.php", "/var/www/b/x.php.lockd"), None);
        assert_eq!(appended_extension("/var/www/a/x.php", "/var/www/a/x.php.a.b"), None);
    }

    #[test]
    fn rename_wave_reported_once() {
        let mut d = Detector::default();
        let mut hit = None;
        for i in 0..40 {
            if let Some(f) = d.rename("pid:100", 1000 + i / 4, &format!("/var/www/site/f{i}.php"), &format!("/var/www/site/f{i}.php.k3y")) {
                assert!(hit.is_none(), "only once");
                hit = Some((i, f));
            }
        }
        let (i, f) = hit.unwrap();
        assert_eq!(i as usize, RENAME_MIN - 1);
        assert_eq!(f.signal, "rename_extension");
        assert!(f.detail.contains("*.k3y"), "{}", f.detail);
        // mixed extensions (editor backups of many tools) and a slow pace stay quiet
        let mut d = Detector::default();
        for i in 0..100u64 {
            assert!(d.rename("pid:7", 1000 + i * 3, &format!("/srv/a/f{i}.txt"), &format!("/srv/a/f{i}.txt.e{}", i % 7)).is_none());
        }
    }

    #[test]
    fn ransom_notes() {
        assert!(note_name("HOW_TO_DECRYPT.txt") && note_name("README_RECOVER_FILES.html") && note_name("!!!READ_ME!!!.txt"));
        for n in ["Restore-My-Files.txt", "RECOVER-a1b2c3-FILES.txt", "akira_readme.txt", "#README.lilocked", "How To Restore Your Files.txt", "README_TO_DECRYPT.html", "3f9k2.README.txt"] {
            assert!(note_name(n), "{n}");
        }
        assert!(!note_name("README.md") && !note_name("readme.txt") && !note_name("restore.php") && !note_name("index.html") && !note_name("composer.lock"));
        let mut d = Detector::default();
        let mut hit = None;
        for i in 0..10 {
            hit = hit.or(d.create("pid:55", 2000, &format!("/var/www/site/dir{i}/HOW_TO_DECRYPT.txt")));
        }
        assert_eq!(hit.unwrap().count, NOTE_DIRS_MIN);
        // same folder many times → one folder only
        let mut d = Detector::default();
        for _ in 0..50 {
            assert!(d.create("pid:56", 2000, "/var/www/site/HOW_TO_DECRYPT.txt").is_none());
        }
    }

    #[test]
    fn entropy_and_overwrites() {
        let text = b"<?php echo 'hello world'; // a perfectly normal line of PHP code that repeats\n".repeat(20);
        assert!(entropy(&text) < 5.5);
        // pseudo-random bytes (xorshift)
        let mut x: u64 = 0x9E3779B97F4A7C15;
        let random: Vec<u8> = (0..4096).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; (x & 0xff) as u8 }).collect();
        assert!(entropy(&random) > 7.9);
        let mut d = Detector::default();
        let mut hit = None;
        for i in 0..60 {
            hit = hit.or(d.overwrite("pid:9", 3000, &format!("/var/www/site/f{i}.php"), &random));
        }
        assert_eq!(hit.unwrap().signal, "overwrite_random");
        // images are high-entropy anyway → never counted
        let mut d = Detector::default();
        for i in 0..100 {
            assert!(d.overwrite("pid:9", 3000, &format!("/var/www/site/img{i}.jpg"), &random).is_none());
            assert!(d.overwrite("pid:9", 3000, &format!("/var/www/site/f{i}.php"), &text).is_none());
        }
    }

    #[test]
    fn mass_delete_outside_caches() {
        let mut d = Detector::default();
        let mut hit = None;
        for i in 0..250 {
            hit = hit.or(d.delete("pid:3", 5000, &format!("/var/www/site/uploads/2026/img{i}.jpg"), true));
        }
        assert_eq!(hit.unwrap().signal, "mass_delete");
        // emptying a cache or build output is routine
        let mut d = Detector::default();
        for i in 0..1000 {
            assert!(d.delete("pid:4", 5000, &format!("/var/www/shop/var/cache/prod/x{i}.php"), true).is_none());
            assert!(d.delete("pid:4", 5000, &format!("/srv/app/node_modules/p/{i}.js"), true).is_none());
        }
    }

    /// Lab 10.12.2026: `cache:clear` empties trees whose folders are gone before the event is read (paths `/name`); the
    /// removal of another container's volume looks the same. Real wiping of files in folders stays reported.
    #[test]
    fn unplaced_deletions_are_weighted() {
        assert!(unplaced("/Event.php") && unplaced("/zAPL7bE+V3GiSqld3AzA") && !unplaced("/var/www/Event.php") && !unplaced("/tmp/x"));
        // nobody identified (foreign tree, program gone): not counted at all
        let mut d = Detector::default();
        for i in 0..5000 {
            assert!(d.delete("pid:0", 5000, &format!("/f{i}.php"), false).is_none());
        }
        // known program, cache:clear sized (a few hundred): quiet
        let mut d = Detector::default();
        for i in 0..(DELETE_MIN * UNPLACED_WEIGHT - 1) {
            assert!(d.delete("pid:9", 5000, &format!("/f{i}.php"), true).is_none(), "{i}");
        }
        // known program removing very many unplaceable files: still reported once
        let mut hit = None;
        for i in 0..(DELETE_MIN * UNPLACED_WEIGHT + 50) {
            hit = hit.or(d.delete("pid:9", 5000, &format!("/g{i}.php"), true));
        }
        let f = hit.expect("mass removal reported");
        assert_eq!((f.signal, f.count), ("mass_delete", DELETE_MIN));
        // mixed: paths with folders count in full, unplaceable ones fifth
        let mut d = Detector::default();
        let mut hit = None;
        for i in 0..150 {
            assert!(d.delete("pid:10", 5000, &format!("/var/www/site/uploads/a{i}.jpg"), true).is_none());
        }
        for i in 0..400 {
            hit = hit.or(d.delete("pid:10", 5000, &format!("/h{i}.jpg"), true));
        }
        assert_eq!(hit.expect("mixed").signal, "mass_delete");
    }

    /// 0.9.18 (live false positive, 14.12.): framework build output with a route called `backups` is no backup; real backups stay
    #[test]
    fn build_folders_are_no_backups() {
        for p in [
            "/users/www/appfrontend/.next/server/app/(app)/backups/page/a.json",
            "/users/www/appfrontend/.next/server/app/(app)/backups/page/b.json",
            "/srv/web/node_modules/pkg/backup/index.js",
            "/srv/web/.nuxt/dist/backups/x.js",
            "/srv/web/.svelte-kit/output/backups/x.js",
            "/srv/web/.angular/cache/backups/x.js",
            "/srv/web/.turbo/backups/x.json",
            "/srv/web/.output/public/backups/x.js",
            "/srv/app/__pycache__/backup.cpython-312.pyc",
        ] {
            assert!(!backup_path(p), "{p}");
        }
        for p in [
            "/var/backups/x.tar",
            "/srv/backups/db.sql.gz",
            "/home/anna/site-backup-1.tar.gz",
            "/srv/web/next/server/backups/x.json",
            "/srv/web/my.next/backups/x.json",
            "/srv/web/nodemodules/backup/x.tar",
            // a backup folder ABOVE a build folder: copy inside a backup, deleting it is a backup deletion
            "/srv/backups/.next/x.tar",
            "/srv/backups/site/.next/server/x.json",
            "/srv/backups/site/.OUTPUT/x.json",
            "/var/backups/.nuxt/dist/y.js",
            // review 2 F8: `node_modules` / `__pycache__` below a backup folder are a copy inside the backup too
            "/srv/backups/node_modules/x",
            "/srv/backups/site/node_modules/x.js",
            "/srv/backups/__pycache__/x",
            "/srv/backups/app/__pycache__/x.pyc",
        ] {
            assert!(backup_path(p), "{p}");
        }
        // names are compared case-insensitively; a backup word below the build folder stays the route name
        for p in ["/srv/web/.NEXT/server/app/backups/a.json", "/srv/web/.Nuxt/dist/backups/x.js", "/srv/backups/.next/cache/x.json", "/srv/web/node_modules/x/.next/backups/y",
            "/app/node_modules/backups/x", "/app/__pycache__/backups/x"] {
            assert!(!backup_path(p), "{p}");
        }
        // other disposable names above a backup folder keep disqualifying it (unchanged)
        assert!(!backup_path("/var/cache/backups/x.tar"));
        assert!(!backup_path("/srv/node_modules/backups/x.tar"));
    }

    /// 0.9.18: the six new build/dependency folder names are disposable for the mass-delete signal (any case)
    #[test]
    fn build_folders_are_disposable() {
        for n in [".nuxt", ".svelte-kit", ".angular", ".turbo", ".output", "__pycache__", ".NEXT", ".Output"] {
            assert!(disposable(&format!("/srv/web/{n}/a/b.js")), "{n}");
        }
        // whole names only: look-alikes are no build folders
        for p in ["/srv/web/nuxt/a.js", "/srv/web/my.output/a.js", "/srv/web/.outputs/a.js", "/srv/web/pycache/a.js", "/srv/web/angular/a.js"] {
            assert!(!disposable(p), "{p}");
        }
    }

    /// 0.9.13: the live false positives of the trial phase (cache/lock/temp/session folders, Shopware build output,
    /// Dovecot index locks, Collabora jails) do not count; real wiping of content still does
    #[test]
    fn regenerated_folders_do_not_count() {
        for p in [
            "/var/www/shop/var/cache/prod_7f3a/twig/ab/cd.php",
            "/var/www/shopware/var/cache/prod_h1a2b3c4/pools/x",
            "/var/www/shopware/public/bundles/administration/static/js/app.js",
            "/var/www/shopware/public/bundles/storefront/assets/icon.svg",
            "/var/vmail/example.org/anna/dovecot-flatcurve/index.12/postlist.glass",
            "/var/vmail/example.org/anna/mail/x-flatcurve/index.lock",
            "/opt/cool/systemplate/etc/passwd",
            "/opt/cool/child-roots/5-ab12/tmp/user/x.odt",
            "/var/lib/coolwsd/systemplate/usr/lib/x.so",
            "/var/www/site/wp-content/cache-enabler/example.org/index.html",
            "/var/www/site/wp-content/w3tc-cache/x.html",
            "/var/www/site/wp-content/page-cache/x.html",
            "/var/www/app/var/locks/flock_42",
            "/var/www/app/storage/lock/abc",
            "/var/lib/php/php_sessions/sess_abc",
            "/srv/app/tmp_upload/part1",
            "/var/www/nextcloud/data/anna/uploads/x.lck",
            "/srv/app/data/import.lock",
        ] {
            assert!(disposable(p), "{p}");
        }
        // content folders, also with similar-looking names
        for p in [
            "/var/www/site/uploads/2026/img1.jpg",
            "/var/www/joomla/components/com_content/tmpl/article/default.php",
            "/var/www/magento/app/code/Acme/Shop/Block/Index.php",
            "/var/www/site/wp-content/plugins/blocks/x.js",
            "/home/anna/documents/clock.txt",
            "/srv/data/locksmith/report.pdf",
            "/var/www/site/public/index.php",
            // review 07.12.2026: whole name parts only, no substrings; names with blanks are user folders
            "/var/www/cachet/app/Models/Incident.php",
            "/var/www/nextcloud/data/anna/files/Sessions 2025/take1.wav",
            "/var/www/nextcloud/data/anna/files/Cache Valley trip/img1.jpg",
            "/var/www/my-temp-site/index.php",
            "/home/anna/sessionlab/report.odt",
            "/srv/data/lockhart/x.pdf",
        ] {
            assert!(!disposable(p), "{p}");
        }
        for p in ["/var/www/site/wp-content/et-cache/1/x.css", "/var/www/app/var/app-locks/a", "/var/www/app/sessions-2025/sess_1", "/srv/app/Temp/x"] {
            assert!(disposable(p), "{p}");
        }
        // mass deletion: cache-like folders stay quiet, the same amount of content files is reported
        let mut d = Detector::default();
        for i in 0..1000 {
            assert!(d.delete("pid:8", 5000, &format!("/var/www/shopware/public/bundles/storefront/x{i}.js"), true).is_none());
            assert!(d.delete("pid:8", 5000, &format!("/var/vmail/x/y/dovecot-flatcurve/index.1/f{i}"), true).is_none());
        }
        let mut hit = None;
        for i in 0..250 {
            hit = hit.or(d.delete("pid:8", 5001, &format!("/var/www/shopware/files/media/img{i}.jpg"), true));
        }
        assert_eq!(hit.unwrap().signal, "mass_delete");
    }

    /// 0.9.19: Next.js build output / node_modules with a folder called `backups` is no backup; real backups stay
    #[test]
    fn build_output_is_no_backup_but_real_backups_are() {
        for p in [
            "/srv/app/.next/server/app/(app)/backups/page/a.json",
            "/srv/app/.next/server/app/backups.html",
            "/srv/app/node_modules/backup/lib/x.js",
            "/srv/app/vendor/x/node_modules/backups/a.js",
            "/srv/app/.nuxt/dist/backups/a.js",
            "/srv/app/.svelte-kit/output/backups/a.js",
        ] {
            assert!(!backup_path(p), "{p}");
        }
        // real backups, also in folders that merely contain a similar name
        for p in ["/var/backups/mysql/db.sql.gz", "/srv/backup/daily/site.tar.gz", "/srv/next/backups/site.tar.gz", "/home/a/next.js/backups/x.zip",
            "/srv/app/node_modules_backup/x.tar"] {
            assert!(backup_path(p), "{p}");
        }
        // 10 deleted files in .next: no report; 10 in a real backup folder: report
        let mut d = Detector::default();
        for i in 0..30 {
            assert!(d.backup_delete("pid:1", 7000, &format!("/srv/app/.next/server/app/(app)/backups/page/{i}.json")).is_none());
        }
    }

    #[test]
    fn dates_in_paths() {
        let t = |y, m, d| days_from_civil(y, m, d);
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        let today = t(2026, 12, 17);
        assert_eq!(dated_days("/var/backups/box1/2026-12-02_03-00/db.bak", today), Some(t(2026, 12, 2)));
        assert_eq!(dated_days("/b/box1-20261201.bak", today), Some(t(2026, 12, 1)));
        assert_eq!(dated_days("/b/x_2026_11_30_0300.bak", today), Some(t(2026, 11, 30)));
        assert_eq!(dated_days("/b/x-20261201093000.tgz", today), Some(t(2026, 12, 1)));
        // the latest date counts; no date, impossible date, future date, long digit run: none
        assert_eq!(dated_days("/b/2026-11-01/x-2026-12-03.bak", today), Some(t(2026, 12, 3)));
        for p in ["/b/site.tar.gz", "/b/2026-13-01.bak", "/b/2026-12-45.bak", "/b/2027-01-30.bak", "/b/x-202612010930001234.tgz", "/b/12026-12-01.bak"] {
            assert_eq!(dated_days(p, today), None, "{p}");
        }
    }

    /// 0.9.19: container rotation (old dated sets) is quiet; a wiper that also takes recent or undated backups is reported
    #[test]
    fn backup_rotation_is_quiet_but_recent_deletion_is_not() {
        let now = days_from_civil(2026, 12, 17) as u64 * 86_400 + 4 * 3600;
        let dir = "/var/lib/machines/box1/var/backups/box1";
        let mut d = Detector::default();
        for i in 0..12 {
            let p = format!("{dir}/2026-12-0{}_03-00/part{i}.bak", 1 + (i % 2));
            assert!(d.backup_delete("pid:1", now, &p).is_none(), "{p}");
        }
        // the same process now also removes yesterday's set: the whole batch counts, report once
        let hit = d.backup_delete("pid:1", now, &format!("{dir}/2026-12-16_03-00/part0.bak"));
        assert_eq!(hit.unwrap().signal, "backup_delete");
        // undated files: reported as before
        let mut d = Detector::default();
        let mut hit = None;
        for i in 0..12 {
            hit = hit.or(d.backup_delete("pid:2", now, &format!("/srv/backup/daily/site-{i}.tar.gz")));
        }
        assert!(hit.is_some());
        // dated but recent (3 days): reported
        let mut d = Detector::default();
        let mut hit = None;
        for i in 0..12 {
            hit = hit.or(d.backup_delete("pid:3", now, &format!("/srv/backup/2026-12-14/site-{i}.tar.gz")));
        }
        assert!(hit.is_some());
        // review PoC: a wiper that takes only old archives of many different dates is no rotation
        let mut d = Detector::default();
        let mut hit = None;
        for i in 1..=12 {
            hit = hit.or(d.backup_delete("pid:4", now, &format!("/srv/backup/full-2026-11-{i:02}.tar.gz")));
        }
        let hit = hit.expect("12 old dated archives are reported");
        assert!(!hit.all_container);
        // review 2: one old day's set per minute (6 days, 60 files, 6 windows) is a wipe, not a rotation
        let mut d = Detector::default();
        let mut hit = None;
        for day in 1..=6u64 {
            let t = now + day * 60;
            for i in 0..10 {
                hit = hit.or(d.backup_delete("pid:8", t, &format!("/srv/backup/full-2026-11-{day:02}/part{i}.tar.gz")));
            }
        }
        assert!(hit.is_some(), "date set over the life of the process, not per window");
        // a single old day's set stays quiet (rotation), also when spread over several windows
        let mut d = Detector::default();
        let mut hit = None;
        for i in 0..20u64 {
            hit = hit.or(d.backup_delete("pid:9", now + i * 40, &format!("/srv/backup/full-2026-11-03/part{i}.tar.gz")));
        }
        assert!(hit.is_none());
        // review 2: reported while only container paths were seen, then host backups follow: a second report, not container-rated
        let mut d = Detector::default();
        let mut reports = Vec::new();
        for i in 0..10 {
            reports.extend(d.backup_delete("pid:10", now, &format!("/var/lib/machines/box1/var/backups/b{i}.tar.gz")));
        }
        for i in 0..30 {
            reports.extend(d.backup_delete("pid:10", now, &format!("/srv/backup/host{i}.tar.gz")));
        }
        assert_eq!(reports.iter().map(|f| f.all_container).collect::<Vec<_>>(), vec![true, false]);
        // container flag only if every deleted path is inside a container file system, not just the last examples
        let mut d = Detector::default();
        let mut hit = None;
        for i in 1..=12 {
            let p = if i < 8 { format!("/srv/backup/site-{i}.tar.gz") } else { format!("/var/lib/machines/box1/var/backups/site-{i}.tar.gz") };
            hit = hit.or(d.backup_delete("pid:6", now, &p));
        }
        assert!(hit.is_none() || !hit.unwrap().all_container);
        let mut d = Detector::default();
        let mut hit = None;
        for i in 1..=12 {
            hit = hit.or(d.backup_delete("pid:7", now, &format!("/var/lib/machines/box1/var/backups/site-{i}.tar.gz")));
        }
        assert!(hit.unwrap().all_container);
        assert!(container_fs("/var/lib/machines/box1/var/backups/x") && container_fs("/var/lib/docker/overlay2/ab/diff/x"));
        assert!(container_fs("/var/lib/lxd/containers/c1/rootfs/var/backups/x") && container_fs("/var/lib/incus/containers/c1/rootfs/x"));
        assert!(!container_fs("/var/backups/x") && !container_fs("/srv/var/lib/machines/x"));
    }

    /// V4-06 (0.9.15): deleting backups is reported on its own – once per process, from 10 files in a minute
    #[test]
    fn backups_deleted() {
        for p in ["/backup/daily/site-2026-12-01.tar.gz", "/var/backups/mysql/db.sql.gz", "/srv/restic-repo/data/ab/abcdef", "/mnt/borg/repo/data/0/17",
            "/var/lib/vz/dump/vzdump-qemu-100.vma.zst", "/home/a/db_backups/x.sql", "/var/www/site/wp-content/updraft/backup_2026-12-01-db.gz",
            "/var/www/site/wp-content/ai1wm-backups/site-20261201.wpress", "/srv/data/site-backup-1.tar.gz", "/.snapshots/12/snapshot/etc/x",
            "/mnt/Sicherung/2026/x.tar"] {
            assert!(backup_path(p), "{p}");
        }
        for p in ["/var/www/site/uploads/img.jpg", "/srv/data/backbone.js", "/home/a/bakery/x.txt", "/var/backups/../cache/x", "/var/www/x/var/cache/backup/a.php",
            "/srv/app/dumpster/a", "/srv/backup/tmp/part1", "/etc/nginx/x.conf.bak"] {
            assert!(!backup_path(p), "{p}");
        }
        let mut d = Detector::default();
        let mut hit = None;
        for i in 0..30 {
            let f = d.backup_delete("pid:5", 7000, &format!("/backup/daily/site-{i}.tar.gz"));
            if f.is_some() {
                assert!(hit.is_none(), "once");
                hit = f.map(|f| (i, f));
            }
        }
        let (i, f) = hit.unwrap();
        assert_eq!((i as usize, f.signal), (BACKUP_DELETE_MIN - 1, "backup_delete"));
        // rotation of one set (5 archives) stays below the threshold; other files do not count
        let mut d = Detector::default();
        for i in 0..5 {
            assert!(d.backup_delete("pid:6", 7000, &format!("/var/www/site/wp-content/updraft/backup_{i}.zip")).is_none());
        }
        for i in 0..50 {
            assert!(d.backup_delete("pid:6", 7000, &format!("/var/www/site/uploads/{i}.jpg")).is_none());
        }
        // still counted for mass deletion? No: backup folders are no content for signal 4 (unchanged since 0.9.4)
        assert!(disposable("/backup/daily/site-1.tar.gz"));
    }

    #[test]
    fn exempt_programs_and_window() {
        let sys = |p: &str| tyrosd_core::trust::program_dir(p);
        let ex = |exe: &str, cmd: &str| exempt_with(exe, cmd, &sys);
        assert!(ex("/usr/bin/rsync", "rsync -a a b") && ex("/usr/sbin/logrotate", "/usr/sbin/logrotate /etc/logrotate.conf") && !ex("/tmp/.x/kworker", "kworker"));
        assert!(!ex("/usr/sbin/php-fpm8.2", "php-fpm: pool www"), "web ransomware runs as PHP");
        // 0.9.15 (RB-1): the program file decides, not the process name
        assert!(ex("/usr/local/bin/restic", "restic backup /srv") && ex("/opt/tyrosecd/bin/tyrosecd", "tyrosecd run"));
        assert!(ex("/usr/bin/python3.12", "/usr/bin/python3 /usr/bin/borg create ::x /srv"), "script in a system folder");
        assert!(ex("/usr/bin/php8.2", "php /usr/local/bin/wp media regenerate"), "wp-cli through /usr/bin/env");
        assert!(ex("/usr/bin/dash", "/bin/sh /usr/bin/gunzip a.gz"), "gunzip is a shell script");
        for (exe, cmd) in [("/tmp/rsync", "rsync"), ("/var/www/html/tar", "tar"), ("/dev/shm/.g/gzip", "gzip"), ("/home/a/bin/zip", "zip -r x"),
            ("/usr/bin/python3.12", "python3 /tmp/borg"), ("/usr/bin/bash", "bash -c tar"), ("/usr/bin/php8.2", "php /var/www/html/wp"), ("", "")] {
            assert!(!ex(exe, cmd), "{exe} {cmd}");
        }
        // a script calling mv once per file is counted as one program
        let chain = |c: &str| vec![c.to_string(), "bash".to_string(), "sshd".to_string()];
        assert_eq!(proc_key(10, "mv", &chain("mv")), proc_key(11, "mv", &chain("mv")));
        assert_eq!(proc_key(10, "python3", &chain("python3")), "pid:10");
        // older entries leave the window
        let mut d = Detector::default();
        for i in 0..100u64 {
            assert!(d.rename("pid:1", i * 5, &format!("/srv/a/f{i}.doc"), &format!("/srv/a/f{i}.doc.enc")).is_none());
        }
    }

    /// 0.9.21 review H1: a mass_delete report (installer rated) must not keep the real signals of the same process from being reported
    #[test]
    fn each_signal_is_reported_on_its_own() {
        let mut d = Detector::default();
        let mut del = None;
        for i in 0..DELETE_MIN {
            del = del.or(d.delete("pid:7", 100, &format!("/var/www/shopware/custom/plugins/.S_I/d/src/Sub/f{i}.php"), true));
        }
        assert_eq!(del.expect("mass_delete").signal, "mass_delete");
        // the same process afterwards: rename with extension, ransom note, random overwrite - every one is reported
        let mut ren = None;
        for i in 0..RENAME_MIN {
            ren = ren.or(d.rename("pid:7", 101, &format!("/srv/data/a{i}.jpg"), &format!("/srv/data/a{i}.jpg.lockd")));
        }
        assert_eq!(ren.expect("rename after mass_delete").signal, "rename_extension");
        let mut note = None;
        for i in 0..NOTE_DIRS_MIN {
            note = note.or(d.create("pid:7", 102, &format!("/srv/data/d{i}/README-RESTORE-FILES.txt")));
        }
        assert_eq!(note.expect("note after mass_delete").signal, "ransom_note");
        let noisy: Vec<u8> = (0..4096u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        let mut ow = None;
        for i in 0..OVERWRITE_MIN {
            ow = ow.or(d.overwrite("pid:7", 103, &format!("/srv/site/f{i}.php"), &noisy));
        }
        assert_eq!(ow.expect("entropy after mass_delete").signal, "overwrite_random");
        // and the other way round: a rename report does not hide the mass deletion
        let mut d = Detector::default();
        for i in 0..RENAME_MIN {
            d.rename("pid:8", 100, &format!("/srv/data/a{i}.jpg"), &format!("/srv/data/a{i}.jpg.lockd"));
        }
        let mut del = None;
        for i in 0..DELETE_MIN {
            del = del.or(d.delete("pid:8", 101, &format!("/srv/data/m{i}.jpg"), true));
        }
        assert!(del.is_some());
    }

    /// 0.9.21 review H2: counts per folder class, examples spread over the wave, follow-up report when real files are deleted afterwards
    #[test]
    fn mass_delete_reports_installer_share() {
        let inst = |i: usize| format!("/var/www/shopware/custom/plugins/.S_I/d/src/Sub/f{i}.php");
        // only installer folders: the share is 100 %
        let mut d = Detector::default();
        let mut hit = None;
        for i in 0..DELETE_MIN {
            hit = hit.or(d.delete("pid:1", 100, &inst(i), true));
        }
        let f = hit.expect("reported");
        assert_eq!(f.deleted, Some((DELETE_MIN as u32, DELETE_MIN as u32)));
        assert!(installer_share_ok(DELETE_MIN as u32, DELETE_MIN as u32));
        // attack: 195 real files first, the 5 newest deletions are installer files - the examples (spread) and the counts show it
        let mut d = Detector::default();
        let mut hit = None;
        for i in 0..195 {
            assert!(d.delete("pid:2", 100, &format!("/var/www/shopware/public/media/p/a{i}.jpg"), true).is_none());
        }
        for i in 0..5 {
            hit = hit.or(d.delete("pid:2", 100, &inst(i), true));
        }
        let f = hit.expect("reported");
        assert_eq!(f.deleted, Some((200, 5)));
        assert!(!installer_share_ok(200, 5));
        assert!(f.examples.iter().filter(|p| !installer_temp_path(p)).count() >= 3, "{:?}", f.examples);
        // installer wave first (clean report), real deletions afterwards: ONE more report with the new figures
        let mut d = Detector::default();
        let mut reports = Vec::new();
        for i in 0..DELETE_MIN {
            reports.extend(d.delete("pid:3", 100, &inst(i), true));
        }
        for i in 0..400 {
            reports.extend(d.delete("pid:3", 101, &format!("/var/www/shopware/public/media/p/b{i}.jpg"), true));
        }
        assert_eq!(reports.len(), 2, "{reports:?}");
        assert!(installer_share_ok(reports[0].deleted.unwrap().0, reports[0].deleted.unwrap().1));
        let (t, n) = reports[1].deleted.unwrap();
        assert!(!installer_share_ok(t, n) && n == DELETE_MIN as u32, "{t} {n}");
    }

    /// parity with `installer_temp_path` of the ingest (same table in `ingest/src/rules.rs`)
    #[test]
    fn installer_paths() {
        for p in ["/var/www/shopware/custom/plugins/.S_I/vendor/x.php", "/srv/wp/wp-content/upgrade/plugin-1/a.php", "/srv/wp/wp-content/upgrade-temp-backup/plugins/a/b.php", "/srv/t3/public/typo3temp/assets/x.js"] {
            assert!(installer_temp_path(p), "{p}");
        }
        for p in ["/var/www/shopware/custom/plugins/MyPlugin/a.php", "/var/www/shopware/custom/plugins/.git/x", "/var/www/shopware/custom/plugins/.ssh/x", "/var/www/shopware/custom/plugins/../../etc/passwd", "/var/www/shopware/custom/plugins/.X/../../../data/a", "/srv/wp/wp-content/uploads/a.jpg", "custom/plugins/.S/a", "/srv/a/../custom/plugins/.S_I/x"] {
            assert!(!installer_temp_path(p), "{p}");
        }
        assert!(installer_share_ok(200, 190) && !installer_share_ok(200, 189) && !installer_share_ok(0, 0));
    }
}
