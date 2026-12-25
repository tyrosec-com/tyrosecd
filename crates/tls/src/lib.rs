//! TLS plaintext observer for web servers (stages T1-T3 of the eBPF/TLS plan, 18.12.2026).
//!
//! Observer only: uprobes on `SSL_read`/`SSL_write` of the web server's OpenSSL deliver the bytes the server reads and
//! writes after decryption; a helper process (child of the agent) reassembles them, parses them strictly, judges them
//! with the web rule engine in shadow mode and reports only counters and redacted findings. Nothing is ever blocked,
//! changed or sent to the web server; the clear text never leaves the helper's memory.
//!
//! Switched off by default. It runs only after a person switched it on for this server (`tyrosecd tls enable`).

/// Lab and test switches of the TLS observer (`TYROSD_TLS_RATE`, `_CONN_OFF`, `_FORCE_SYSCALL`, `_POLL_SECS`): read only in a lab
/// build (feature `lab`); a release ignores them, whatever the environment of the process says (0.9.20 review N4).
pub fn lab_env(name: &str) -> Option<String> {
    if cfg!(feature = "lab") {
        std::env::var(name).ok()
    } else {
        None
    }
}

#[cfg(test)]
mod lab_env_tests {
    #[test]
    fn lab_switches_are_ignored_in_a_release_build() {
        std::env::set_var("TYROSD_TLS_LAB_TEST_SWITCH", "1");
        assert_eq!(super::lab_env("TYROSD_TLS_LAB_TEST_SWITCH").is_some(), cfg!(feature = "lab"));
        std::env::remove_var("TYROSD_TLS_LAB_TEST_SWITCH");
    }
}

pub mod budget;
pub mod config;
pub mod conn;
pub mod h2;
pub mod helper;
pub mod hpack;
mod hpack_tables;
pub mod http1;
pub mod inspect;
pub mod pipeline;
pub mod quick;
pub mod redact;
pub mod supervisor;
pub mod support;

#[cfg(feature = "bpf")]
pub mod loader;

pub use supervisor::{current_state, start};

/// Test-only allocator that counts the live bytes of the current thread (each test runs in its own thread): lets tests
/// compare what the budget counts with what is really allocated.
#[cfg(test)]
pub(crate) mod testalloc {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    thread_local! { static LIVE: Cell<isize> = const { Cell::new(0) }; }

    pub struct Counting;
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            LIVE.with(|c| c.set(c.get() + l.size() as isize));
            System.alloc(l)
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            LIVE.with(|c| c.set(c.get() - l.size() as isize));
            System.dealloc(p, l)
        }
        unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
            LIVE.with(|c| c.set(c.get() + n as isize - l.size() as isize));
            System.realloc(p, l, n)
        }
    }
    pub fn live() -> isize {
        LIVE.with(|c| c.get())
    }
}

#[cfg(test)]
#[global_allocator]
static COUNTING: testalloc::Counting = testalloc::Counting;
