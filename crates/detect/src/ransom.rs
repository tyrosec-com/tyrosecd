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
    reported: bool,
    /// (time, path) of deleted backup files (signal 5, reported on its own)
    backups: VecDeque<(u64, String)>,
    backups_reported: bool,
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
        if same.len() >= RENAME_MIN && !s.reported {
            s.reported = true;
            return Some(Finding {
                signal: "rename_extension",
                count: same.len(),
                detail: format!("{} files renamed to *.{e} within {WINDOW_S} s", same.len()),
                examples: same.iter().rev().take(5).map(|r| r.2.clone()).collect(),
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
        if n >= NOTE_DIRS_MIN && !s.reported {
            s.reported = true;
            return Some(Finding { signal: "ransom_note", count: n, detail: format!("note “{name}” created in {n} folders within {WINDOW_S} s"), examples });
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
        if s.overwrites.len() >= OVERWRITE_MIN && !s.reported {
            s.reported = true;
            return Some(Finding {
                signal: "overwrite_random",
                count: s.overwrites.len(),
                detail: format!("{} text files overwritten with near-random content within {WINDOW_S} s", s.overwrites.len()),
                examples: s.overwrites.iter().rev().take(5).map(|r| r.1.clone()).collect(),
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
        let s = self.state(key, now);
        if unplaced {
            if s.unplaced.len() < MAX_UNPLACED {
                s.unplaced.push_back((now, path.to_string()));
            }
        } else if s.deletes.len() < MAX_ITEMS {
            s.deletes.push_back((now, path.to_string()));
        }
        let weighted = s.deletes.len() + s.unplaced.len() / UNPLACED_WEIGHT;
        if weighted >= DELETE_MIN && !s.reported {
            s.reported = true;
            return Some(Finding {
                signal: "mass_delete",
                count: weighted,
                detail: format!("{weighted} files deleted within {WINDOW_S} s"),
                examples: s.deletes.iter().chain(s.unplaced.iter()).rev().take(5).map(|r| r.1.clone()).collect(),
            });
        }
        None
    }

    /// File deleted: backup files (signal 5). Reported once per process, independent of signals 1–4.
    pub fn backup_delete(&mut self, key: &str, now: u64, path: &str) -> Option<Finding> {
        if !backup_path(path) {
            return None;
        }
        let s = self.state(key, now);
        if s.backups.len() < MAX_ITEMS {
            s.backups.push_back((now, path.to_string()));
        }
        if s.backups.len() >= BACKUP_DELETE_MIN && !s.backups_reported {
            s.backups_reported = true;
            return Some(Finding {
                signal: "backup_delete",
                count: s.backups.len(),
                detail: format!("{} backup files deleted within {WINDOW_S} s", s.backups.len()),
                examples: s.backups.iter().rev().take(5).map(|r| r.1.clone()).collect(),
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
}
