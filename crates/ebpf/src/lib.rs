//! eBPF capability probe (stage E0) and TLS readability measurement (stage T0) – both READ-ONLY.
//!
//! * E0: which eBPF level (A-D) could this server run, and why not – nothing is attached, no sensor is started.
//!   Passive reading of files + an active probe of minimal `bpf(2)` calls in a child process with a time limit,
//!   result cached per `boot_id`/kernel.
//! * T0: which web servers run, how they are linked to a TLS library, UDP 443, kTLS – from `/proc` and the ELF
//!   headers of the program files (never executed, no `ldd`).
//!
//! Both only produce information for the inventory; they raise no alarm and change no score.

pub mod decide;
pub mod elf;
pub mod events;
pub mod passive;
pub mod policy;
pub mod sensor;
pub mod supervisor;
pub mod sysbpf;
pub mod tls;
pub mod unit;
pub mod wire;
#[cfg(feature = "bpf")]
pub mod worker;

pub use decide::Ebpf;

use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

/// Time limit of the active probe (whole child process)
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const CACHE_FILE: &str = "ebpf-probe.json";
const BLOCKLIST_FILE: &str = "ebpf-blocklist.txt";

static CURRENT: Mutex<Option<serde_json::Value>> = Mutex::new(None);

/// Tests that switch the global chain correlation on or off (the supervisor does it when a helper reports ready)
/// must not run at the same time
#[cfg(test)]
pub static CHAIN_TEST_LOCK: Mutex<()> = Mutex::new(());

/// The last result (for the inventory); `None` until the first probe is done. Since 0.9.20 (stage E1) it carries the
/// state of the sensors in `run` (what is switched on, counters, why not) and the active groups in `active`.
pub fn current() -> Option<serde_json::Value> {
    let mut v = CURRENT.lock().ok().and_then(|g| g.clone())?;
    if let (Some(run), Some(o)) = (supervisor::status(), v.as_object_mut()) {
        if run["state"] == "running" {
            o.insert("active".into(), run["sensors"].clone());
        }
        o.insert("run".into(), run);
    }
    Some(v)
}

/// Level (`A`..`D`) of the last probe result, empty before the first probe
pub fn level() -> String {
    CURRENT.lock().ok().and_then(|g| g.as_ref().and_then(|v| v["level"].as_str().map(String::from))).unwrap_or_default()
}

/// Starts the sensor supervisor (stage E1). It does nothing at all unless the local key, the central policy and the
/// probe allow it (see `policy`); `hooks.notify(kind, detail)` carries the lifecycle messages.
pub fn start_sensors(data_dir: String, stop: &'static std::sync::atomic::AtomicBool, hooks: supervisor::Hooks) {
    if std::env::var("TYROSD_EBPF").is_ok_and(|v| v == "0") {
        return;
    }
    let kernel = passive::read(Path::new("/")).kernel;
    let dd = data_dir.clone();
    let k2 = kernel.clone();
    let _ = std::thread::Builder::new().name("ebpf-sup".into()).spawn(move || {
        // the probe runs 45 s after the start; the supervisor waits for it
        let sup = supervisor::Supervisor {
            data_dir: dd.clone(),
            budget: supervisor::Budget::default(),
            spawner: Box::new(supervisor::ProcessSpawner),
            decide: Box::new(move || policy::current(&dd, &level(), &k2)),
            hooks,
            kernel,
            tune: None,
        };
        sup.run(stop);
    });
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// LINUX_VERSION_CODE of a release string
pub fn version_code(release: &str) -> u32 {
    let (a, b, c) = passive::kernel_version(release);
    (a.min(255) << 16) + (b.min(255) << 8) + c.min(255)
}

fn read_cache(data_dir: &str, p: &passive::Passive) -> Option<Ebpf> {
    let s = std::fs::read_to_string(Path::new(data_dir).join(CACHE_FILE)).ok()?;
    let e: Ebpf = serde_json::from_str(&s).ok()?;
    // the same boot of the same kernel – otherwise the answer may have changed
    (!p.boot_id.is_empty() && e.boot_id == p.boot_id && e.kernel == p.kernel && !e.level.is_empty()).then_some(e)
}

fn write_cache(data_dir: &str, e: &Ebpf) {
    let dir = Path::new(data_dir);
    let tmp = dir.join(format!("{CACHE_FILE}.tmp"));
    if let Ok(js) = serde_json::to_vec(e) {
        let written = std::fs::write(&tmp, js).is_ok();
        #[cfg(unix)]
        if written {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        if written && std::fs::rename(&tmp, dir.join(CACHE_FILE)).is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

/// Local additions to the block list: one kernel release part per line (`#` = comment), file in the data folder
fn local_blocklist(data_dir: &str) -> Vec<String> {
    std::fs::read_to_string(Path::new(data_dir).join(BLOCKLIST_FILE)).map(|s| s.lines().take(200).map(|l| l.trim().to_string()).collect()).unwrap_or_default()
}

/// Probe with a replaceable active part (tests): `active(kver)` is only called when nothing forbids the active probe.
pub fn probe_with(root: &Path, extra_blocklist: &[String], active: impl FnOnce(u32) -> sysbpf::Outcome) -> Ebpf {
    probe_with_mode(root, extra_blocklist, true, active)
}

/// Like `probe_with`; `allow_active = false` reads files only (standard build without a local key): nothing is forked and
/// no `bpf(2)` call is made, the level is D with the reason of the first obstacle or `passive_only`.
pub fn probe_with_mode(root: &Path, extra_blocklist: &[String], allow_active: bool, active: impl FnOnce(u32) -> sysbpf::Outcome) -> Ebpf {
    probe_with_mode_ex(root, extra_blocklist, allow_active, false, active)
}

/// `ignore_lists` = `--force`: the kernel/distribution lists and the version limit do not stop the active part (the caller warned the person)
pub fn probe_with_mode_ex(root: &Path, extra_blocklist: &[String], allow_active: bool, ignore_lists: bool, active: impl FnOnce(u32) -> sysbpf::Outcome) -> Ebpf {
    let t = std::time::Instant::now();
    let p = passive::read(root);
    let outcome = (allow_active && decide::skip_active_ex(&p, extra_blocklist, ignore_lists).is_none()).then(|| active(version_code(&p.kernel)));
    let mut e = decide::decide(&p, extra_blocklist, outcome.as_ref());
    e.probe_ms = t.elapsed().as_millis() as u64;
    e.probed_at = now();
    e
}

/// The real probe with cache. `force` = ignore the cache (`tyrosecd ebpf probe`). Never panics, never fails: a
/// problem is a level D with the reason `probe_failed`.
pub fn probe(root: &Path, data_dir: &str, force: bool) -> Ebpf {
    probe_ex(root, data_dir, force, false)
}

/// May the ACTIVE part (fork + `bpf(2)` calls) run? Only where someone asked for the sensors: a build that contains them, a
/// local key (`tyrosecd ebpf enable`) or `explicit` (`tyrosecd ebpf probe --active`). The standard release reads files only.
pub fn active_allowed(data_dir: &str, explicit: bool) -> bool {
    explicit || cfg!(feature = "bpf") || matches!(policy::read_local(data_dir).ebpf.as_str(), "auto" | "on")
}

/// `probe` with the explicit request for the active part (`tyrosecd ebpf probe --active`)
pub fn probe_ex(root: &Path, data_dir: &str, force: bool, explicit: bool) -> Ebpf {
    probe_ex2(root, data_dir, force, explicit, false)
}

/// Would the active part be stopped by the kernel/distribution lists (or the version limit) on this host? `Some(reason)` = yes.
pub fn active_list_block(root: &Path, data_dir: &str) -> Option<&'static str> {
    let p = passive::read(root);
    let r = decide::skip_active_ex(&p, &local_blocklist(data_dir), false);
    let r_forced = decide::skip_active_ex(&p, &local_blocklist(data_dir), true);
    // only the lists count here: what `--force` would lift
    if r != r_forced { r } else { None }
}

/// `probe_ex` with `ignore_lists` (`tyrosecd ebpf probe --active --force`)
pub fn probe_ex2(root: &Path, data_dir: &str, force: bool, explicit: bool, ignore_lists: bool) -> Ebpf {
    tyrosd_core::guard::isolated("ebpf probe", || {
        let p = passive::read(root);
        let allow = active_allowed(data_dir, explicit);
        if !force {
            // a passive answer from before the sensors were asked for is not good enough any more
            if let Some(e) = read_cache(data_dir, &p).filter(|e| !(allow && e.reason == "passive_only")) {
                return e;
            }
        }
        let extra = local_blocklist(data_dir);
        let e = probe_with_mode_ex(root, &extra, allow, ignore_lists, |kver| sysbpf::probe(PROBE_TIMEOUT, kver));
        write_cache(data_dir, &e);
        e
    })
    .unwrap_or_else(|| Ebpf { level: "D".into(), reason: "probe_failed".into(), probed_at: now(), ..Default::default() })
}

/// Start the probe once in the background (45 s after the start, so it never competes with the start); the result is
/// stored for `current()`. Switch off completely with `TYROSD_EBPF_PROBE=0`.
pub fn start(data_dir: String) {
    if std::env::var("TYROSD_EBPF_PROBE").is_ok_and(|v| v == "0") {
        return;
    }
    let _ = std::thread::Builder::new().name("ebpf-probe".into()).spawn(move || {
        std::thread::sleep(Duration::from_secs(45));
        let mut e = probe(Path::new("/"), &data_dir, false);
        // an answer "not permitted" from before the last (re)start may be outdated: the service unit may have got the
        // drop-in of `tyrosecd ebpf enable` since - ask again once per start (passive reading only, nothing is loaded)
        if e.level == "D" && (e.reason == "eperm" || e.reason == "seccomp") {
            e = probe(Path::new("/"), &data_dir, true);
        }
        if let (Ok(mut g), Ok(v)) = (CURRENT.lock(), serde_json::to_value(&e)) {
            *g = Some(v);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use sysbpf::*;

    fn fixture() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let w = |p: &str, b: &str| {
            let f = d.path().join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, b).unwrap();
        };
        w("proc/sys/kernel/osrelease", "6.8.0-45-generic\n");
        w("proc/sys/kernel/random/boot_id", "boot-1\n");
        w("sys/kernel/btf/vmlinux", "BTF");
        w("proc/self/status", "CapEff:\t000001ffffffffff\nSeccomp:\t0\n");
        d
    }

    #[test]
    fn version_code_matches_the_kernel_macro() {
        assert_eq!(version_code("5.15.0-91-generic"), (5 << 16) + (15 << 8));
        assert_eq!(version_code("4.19.289"), (4 << 16) + (19 << 8) + 255);
        assert_eq!(version_code(""), 0);
    }

    #[test]
    fn active_part_runs_only_when_allowed() {
        let d = fixture();
        let mut calls = 0;
        let e = probe_with(d.path(), &[], |_| {
            calls += 1;
            Outcome::Done(Steps { r: [0; N_STEPS] })
        });
        assert_eq!((calls, e.level.as_str()), (1, "A"));
        assert!(e.probed_at > 0 && e.active_probe);
        // block list: the closure must not be called
        let e = probe_with(d.path(), &["6.8.0-45".into()], |_| panic!("active probe must be skipped"));
        assert_eq!((e.level.as_str(), e.reason.as_str(), e.active_probe), ("D", "kernel_blocklist", false));
    }

    #[test]
    fn passive_mode_never_calls_the_active_part_and_the_standard_build_is_passive() {
        let d = fixture();
        let e = probe_with_mode(d.path(), &[], false, |_| panic!("no active call in passive mode"));
        assert_eq!((e.level.as_str(), e.reason.as_str(), e.check.as_str(), e.active_probe), ("D", "passive_only", "passive", false));
        assert!(e.features.iter().any(|f| f == "btf_vmlinux"));
        // allowed only by: sensor build, local key, explicit request
        let dd = tempfile::tempdir().unwrap();
        let dds = dd.path().to_str().unwrap();
        assert_eq!(active_allowed(dds, false), cfg!(feature = "bpf"));
        assert!(active_allowed(dds, true));
        policy::write_local(dds, &policy::Local { ebpf: "on".into(), ..Default::default() }).unwrap();
        assert!(active_allowed(dds, false));
        policy::write_local(dds, &policy::Local { ebpf: "off".into(), ..Default::default() }).unwrap();
        assert_eq!(active_allowed(dds, false), cfg!(feature = "bpf"));
    }

    #[cfg(unix)]
    #[test]
    fn the_probe_cache_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let d = fixture();
        let dd = tempfile::tempdir().unwrap();
        let e = probe_with_mode(d.path(), &[], false, |_| panic!("passive"));
        write_cache(dd.path().to_str().unwrap(), &e);
        assert_eq!(std::fs::metadata(dd.path().join(CACHE_FILE)).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn the_local_key_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dd = tempfile::tempdir().unwrap();
        let dds = dd.path().to_str().unwrap();
        policy::write_local(dds, &policy::Local { ebpf: "on".into(), ..Default::default() }).unwrap();
        let m = std::fs::metadata(dd.path().join(policy::LOCAL_FILE)).unwrap().permissions().mode();
        assert_eq!(m & 0o777, 0o600);
    }

    #[test]
    fn a_passive_cache_is_not_used_once_the_active_probe_is_asked_for() {
        let d = fixture();
        let dd = tempfile::tempdir().unwrap();
        let dds = dd.path().to_str().unwrap();
        let e = probe_with_mode(d.path(), &[], false, |_| panic!("passive"));
        write_cache(dds, &e);
        let p = passive::read(d.path());
        assert_eq!(read_cache(dds, &p).unwrap().reason, "passive_only");
    }

    #[test]
    fn cache_is_used_per_boot_and_dropped_on_change() {
        let d = fixture();
        let dd = tempfile::tempdir().unwrap();
        let dds = dd.path().to_str().unwrap();
        let p = passive::read(d.path());
        assert!(read_cache(dds, &p).is_none());
        let e = probe_with(d.path(), &[], |_| Outcome::Timeout);
        assert_eq!(e.reason, "probe_timeout");
        write_cache(dds, &e);
        assert_eq!(read_cache(dds, &p).unwrap().reason, "probe_timeout");
        // new boot -> no cache
        std::fs::write(d.path().join("proc/sys/kernel/random/boot_id"), "boot-2\n").unwrap();
        assert!(read_cache(dds, &passive::read(d.path())).is_none());
        // damaged cache -> ignored, no panic
        std::fs::write(dd.path().join(CACHE_FILE), b"{not json").unwrap();
        assert!(read_cache(dds, &p).is_none());
    }

    #[test]
    fn json_shape_is_stable() {
        let d = fixture();
        let e = probe_with(d.path(), &[], |_| Outcome::Done(Steps { r: [0; N_STEPS] }));
        let v = serde_json::to_value(&e).unwrap();
        for k in ["level", "reason", "features", "kernel", "probed_at", "boot_id", "active"] {
            assert!(v.get(k).is_some(), "{k}");
        }
        assert!(v["features"].is_array() && v["active"].as_array().unwrap().is_empty());
    }

    #[test]
    fn a_missing_data_dir_does_not_break_the_probe() {
        let d = fixture();
        let e = super::probe(d.path(), "/nonexistent/dir/for/test", true);
        assert!(!e.level.is_empty());
    }
}
