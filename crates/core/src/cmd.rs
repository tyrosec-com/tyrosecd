//! Run external programs with a time limit and a size limit for their output.
//!
//! The agent calls helpers like `iptables-save`, `nft`, `ss`, `systemctl` or `rpm`. Without a limit a hanging helper
//! blocks the calling thread for good (purple-team test 2026-12-02: `iptables-save` stuck in the memory throttle of the
//! agent's cgroup). Output is read while the program runs – waiting first and reading afterwards deadlocks as soon as
//! the output fills the pipe.

use std::io::Read;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Result of a finished program: exit status and (possibly cut) stdout
pub struct Output {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    /// stdout was longer than the limit and was cut
    pub truncated: bool,
}

impl Output {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
}

/// Run `cmd` (stdin/stderr closed), read at most `max_bytes` of stdout, kill it after `timeout`.
/// `None`: could not be started or ran into the time limit.
pub fn output(cmd: &mut Command, timeout: Duration, max_bytes: usize) -> Option<Output> {
    let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let mut out = child.stdout.take()?;
    // reader thread keeps the pipe drained; beyond the limit the rest is read and dropped. Shared buffer + done flag:
    // a background child that inherited the pipe can keep it open forever – we never wait for the reader unbounded.
    let shared = std::sync::Arc::new(std::sync::Mutex::new((Vec::new(), false, false))); // (data, truncated, done)
    {
        let shared = shared.clone();
        std::thread::Builder::new()
            .name("cmd-read".into())
            .spawn(move || {
                let mut chunk = [0u8; 64 * 1024];
                loop {
                    match out.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
                            let room = max_bytes.saturating_sub(g.0.len());
                            if n > room {
                                g.1 = true;
                            }
                            g.0.extend_from_slice(&chunk[..n.min(room)]);
                        }
                    }
                }
                shared.lock().unwrap_or_else(|e| e.into_inner()).2 = true;
            })
            .ok()?;
    }
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    // let the reader catch up with what is still in the pipe (at most 2 s, then take what is there)
    let grace = Instant::now() + Duration::from_secs(2);
    while status.is_some() && Instant::now() < grace && !shared.lock().unwrap_or_else(|e| e.into_inner()).2 {
        std::thread::sleep(Duration::from_millis(10));
    }
    let (stdout, truncated) = {
        let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
        (std::mem::take(&mut g.0), g.1)
    };
    Some(Output { status: status?, stdout, truncated })
}

/// Like `output`, but only stdout of a successful run (exit 0) as text
pub fn text(cmd: &mut Command, timeout: Duration, max_bytes: usize) -> Option<String> {
    output(cmd, timeout, max_bytes).filter(|o| o.status.success()).map(|o| o.text())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_and_limits() {
        let o = output(Command::new("sh").args(["-c", "echo hallo; exit 3"]), Duration::from_secs(5), 1024).unwrap();
        assert_eq!((o.text().as_str(), o.status.code()), ("hallo\n", Some(3)));
        // large output does not deadlock and is cut at the limit
        let o = output(Command::new("sh").args(["-c", "head -c 3000000 /dev/zero"]), Duration::from_secs(10), 100_000).unwrap();
        assert!(o.truncated && o.stdout.len() == 100_000);
        // a hanging program is killed at the time limit
        let t = Instant::now();
        assert!(output(Command::new("sleep").arg("30"), Duration::from_millis(300), 1024).is_none());
        assert!(t.elapsed() < Duration::from_secs(5));
        assert!(text(Command::new("sh").args(["-c", "exit 1"]), Duration::from_secs(5), 10).is_none());
        assert!(output(&mut Command::new("/nonexistent/x"), Duration::from_secs(1), 10).is_none());
        // a background child keeping the pipe open does not block the caller
        let t = Instant::now();
        let o = output(Command::new("sh").args(["-c", "echo da; sleep 20 &"]), Duration::from_secs(5), 1024).unwrap();
        assert_eq!(o.text(), "da\n");
        assert!(t.elapsed() < Duration::from_secs(4));
    }
}
