//! Protocol agent ↔ central server (Protobuf over HTTPS, mTLS).
//!
//! Messages are defined here directly as `prost` structs (no protoc
//! required). The file `proto/tyrosd.proto` in this repository describes the same
//! schema for other languages and must be kept in sync.
//!
//! Transport:
//! - `POST /v1/enroll`     EnrollRequest  → EnrollResponse (without client certificate, with one-time token)
//! - `POST /v1/batch`      Batch (zstd)   → BatchAck       (mTLS)
//! - `POST /v1/heartbeat`  Heartbeat      → HeartbeatAck   (mTLS)
//!
//! Tamper evidence: every `Envelope` carries `seq` (gapless, increasing) and
//! `prev_hash` = SHA-256 of the encoded preceding envelope.

/// Protocol version (master plan 27.2 B5). The central server accepts at least N-1.
pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Clone, PartialEq, prost::Message)]
pub struct EnrollRequest {
    #[prost(string, tag = "1")]
    pub token: String,
    #[prost(string, tag = "2")]
    pub csr_pem: String,
    #[prost(message, optional, tag = "3")]
    pub host: Option<HostInfo>,
    #[prost(uint32, tag = "4")]
    pub protocol: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct EnrollResponse {
    #[prost(string, tag = "1")]
    pub host_id: String,
    /// Client certificate (signed by the central server's agent CA)
    #[prost(string, tag = "2")]
    pub cert_pem: String,
    /// CA the agent uses to verify the server certificate (self-hosted/test only; otherwise empty = Web PKI)
    #[prost(string, tag = "3")]
    pub server_ca_pem: String,
    #[prost(string, tag = "4")]
    pub tenant: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct HostInfo {
    #[prost(string, tag = "1")]
    pub hostname: String,
    #[prost(string, tag = "2")]
    pub os: String,
    #[prost(string, tag = "3")]
    pub kernel: String,
    #[prost(string, tag = "4")]
    pub arch: String,
    #[prost(string, tag = "5")]
    pub agent_version: String,
    #[prost(string, tag = "6")]
    pub backend: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Batch {
    #[prost(uint32, tag = "1")]
    pub protocol: u32,
    /// encoded `Envelope`s, exactly as in the spool (the hash chain runs over these bytes)
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub envelopes: Vec<Vec<u8>>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct BatchAck {
    /// highest durably stored seq (the agent may delete everything ≤ this)
    #[prost(uint64, tag = "1")]
    pub acked_seq: u64,
    /// paths for which the central server lacks the base → send full content
    #[prost(string, repeated, tag = "2")]
    pub resync_paths: Vec<String>,
    /// broken chain detected (info only; the central server raises the alert itself)
    #[prost(bool, tag = "3")]
    pub chain_gap: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Envelope {
    #[prost(uint64, tag = "1")]
    pub seq: u64,
    #[prost(bytes = "vec", tag = "2")]
    pub prev_hash: Vec<u8>,
    #[prost(int64, tag = "3")]
    pub ts_ns: i64,
    #[prost(oneof = "envelope::Body", tags = "10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21")]
    pub body: Option<envelope::Body>,
}

pub mod envelope {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Body {
        #[prost(message, tag = "10")]
        File(super::FileEvent),
        #[prost(message, tag = "11")]
        Content(super::FileContent),
        #[prost(message, tag = "12")]
        Metrics(super::MetricBatch),
        #[prost(message, tag = "13")]
        Lifecycle(super::Lifecycle),
        #[prost(message, tag = "14")]
        Check(super::CheckReport),
        #[prost(message, tag = "15")]
        Login(super::LoginEvent),
        #[prost(message, tag = "16")]
        Inventory(super::InventoryReport),
        /// Detection in the agent (reverse shell, shell from the web server, mining/spam connection …)
        #[prost(message, tag = "17")]
        Detection(super::Detection),
        /// Result of an action from the central server (restore, quarantine, block IP)
        #[prost(message, tag = "18")]
        ActionResult(super::ActionResult),
        /// SSH login waiting for approval on a paired phone (since 0.9.0)
        #[prost(message, tag = "19")]
        SshApproval(super::SshApproval),
        /// 0.9.21: course of one SSH session (only with central release `policy.session`)
        #[prost(message, tag = "20")]
        SessionReport(super::SessionReport),
        /// 0.9.21: web traffic of one closed 5-minute bucket
        #[prost(message, tag = "21")]
        WebStats(super::WebStats),
    }
}

/// SSH login waiting for approval (PAM account phase, before the session starts)
#[derive(Clone, PartialEq, prost::Message)]
pub struct SshApproval {
    /// random request id (hex)
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub user: String,
    /// source address of the login
    #[prost(string, tag = "3")]
    pub rhost: String,
    #[prost(string, tag = "4")]
    pub tty: String,
    /// seconds since the epoch
    #[prost(int64, tag = "5")]
    pub requested_at: i64,
}

/// Decision of a paired phone, signed by the phone's key (the agent verifies it – the central server cannot forge it)
#[derive(Clone, PartialEq, prost::Message)]
pub struct ApprovalReply {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(bool, tag = "2")]
    pub allow: bool,
    /// fingerprint of the deciding device
    #[prost(string, tag = "3")]
    pub device_fp: String,
    #[prost(int64, tag = "4")]
    pub signed_at: i64,
    /// ECDSA P-256 / SHA-256, ASN.1 DER, over `approval_message(...)`
    #[prost(bytes = "vec", tag = "5")]
    pub signature: Vec<u8>,
}

/// Phone registered in the central server; trusted by the agent only after local confirmation (`tyrosecd devices add`)
#[derive(Clone, PartialEq, prost::Message)]
pub struct PairedDevice {
    #[prost(string, tag = "1")]
    pub fp: String,
    #[prost(string, tag = "2")]
    pub name: String,
    /// SubjectPublicKeyInfo (DER) of the device key (EC P-256)
    #[prost(bytes = "vec", tag = "3")]
    pub public_key: Vec<u8>,
}

/// Text that a phone signs for an SSH approval
pub fn approval_message(host_id: &str, id: &str, user: &str, rhost: &str, allow: bool, signed_at: i64) -> String {
    format!("tyrosec-ssh-approval\n{host_id}\n{id}\n{user}\n{rhost}\n{}\n{signed_at}", if allow { "allow" } else { "deny" })
}

/// Job from the central server (via the heartbeat response). Fixed kinds only; the agent executes them only
/// if they are enabled locally on the server (`tyrosecd actions enable`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct Action {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    /// restore | quarantine | block_ip | unblock_ip
    #[prost(string, tag = "2")]
    pub kind: String,
    #[prost(string, tag = "3")]
    pub path: String,
    #[prost(string, tag = "4")]
    pub ip: String,
    /// Block duration in seconds (0 = permanent)
    #[prost(uint32, tag = "5")]
    pub duration_s: u32,
    /// Content for restore (zstd)
    #[prost(bytes = "vec", tag = "6")]
    pub content_zstd: Vec<u8>,
    /// SHA-256 of the content (checked after decompression)
    #[prost(bytes = "vec", tag = "7")]
    pub content_hash: Vec<u8>,
    /// File mode for a restored file that no longer exists
    #[prost(uint32, tag = "8")]
    pub mode: u32,
    /// Parameters as JSON (decoy: values such as user/password/secret address – never file content)
    #[prost(string, tag = "9")]
    pub params: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ActionResult {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    #[prost(bool, tag = "2")]
    pub ok: bool,
    #[prost(string, tag = "3")]
    pub message: String,
    /// 0.9.20 (chain/1, L8): what the measure reaches: new | existing | both (empty = not stated)
    #[prost(string, tag = "4")]
    pub affects: String,
}

/// Traffic per port in the last minute (estimated from TCP connections)
#[derive(Clone, PartialEq, prost::Message)]
pub struct PortTraffic {
    #[prost(uint32, tag = "1")]
    pub port: u32,
    /// in = service on this server, out = destination port of an outgoing connection
    #[prost(string, tag = "2")]
    pub dir: String,
    #[prost(uint64, tag = "3")]
    pub rx_bytes: u64,
    #[prost(uint64, tag = "4")]
    pub tx_bytes: u64,
    #[prost(uint32, tag = "5")]
    pub conns: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct FileMeta {
    #[prost(uint64, tag = "1")]
    pub size: u64,
    #[prost(uint32, tag = "2")]
    pub mode: u32,
    #[prost(uint32, tag = "3")]
    pub uid: u32,
    #[prost(uint32, tag = "4")]
    pub gid: u32,
    #[prost(uint64, tag = "5")]
    pub ino: u64,
    #[prost(int64, tag = "6")]
    pub mtime_ns: i64,
    #[prost(int64, tag = "7")]
    pub ctime_ns: i64,
    #[prost(bytes = "vec", tag = "8")]
    pub caps: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct FileEvent {
    /// CREATE, MODIFY, DELETE, RENAME, ATTRIB, WRITE_NOCHANGE, OVERFLOW
    #[prost(string, tag = "1")]
    pub op: String,
    #[prost(string, tag = "2")]
    pub path: String,
    #[prost(string, tag = "3")]
    pub old_path: String,
    #[prost(string, tag = "4")]
    pub backend: String,
    #[prost(int64, tag = "5")]
    pub first_ts_ns: i64,
    #[prost(int32, tag = "6")]
    pub pid: i32,
    #[prost(string, tag = "7")]
    pub exe: String,
    #[prost(string, tag = "8")]
    pub comm: String,
    #[prost(string, repeated, tag = "9")]
    pub proc_chain: Vec<String>,
    /// full, redacted, hash, meta
    #[prost(string, tag = "10")]
    pub mode: String,
    /// Hash of the base (stored version) against which `patch` was created
    #[prost(bytes = "vec", tag = "11")]
    pub base_hash: Vec<u8>,
    /// Hash of the raw content
    #[prost(bytes = "vec", tag = "12")]
    pub raw_hash: Vec<u8>,
    /// Hash of the stored (possibly masked) version after the change
    #[prost(bytes = "vec", tag = "13")]
    pub stored_hash: Vec<u8>,
    /// unified diff (zstd), only if a base exists
    #[prost(bytes = "vec", tag = "14")]
    pub patch_zstd: Vec<u8>,
    /// full (possibly masked) content (zstd) if no base exists
    #[prost(bytes = "vec", tag = "15")]
    pub content_zstd: Vec<u8>,
    #[prost(message, optional, tag = "16")]
    pub meta: Option<FileMeta>,
    #[prost(string, tag = "17")]
    pub note: String,
    #[prost(uint32, tag = "18")]
    pub diff_lines: u32,
}

/// Full content on request of the central server (resync).
#[derive(Clone, PartialEq, prost::Message)]
pub struct FileContent {
    #[prost(string, tag = "1")]
    pub path: String,
    #[prost(bytes = "vec", tag = "2")]
    pub stored_hash: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub content_zstd: Vec<u8>,
    /// Content was not (or no longer) present
    #[prost(bool, tag = "4")]
    pub missing: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct MetricBatch {
    #[prost(message, repeated, tag = "1")]
    pub points: Vec<MetricPoint>,
}

/// 1-minute aggregate (master plan 23.3)
#[derive(Clone, PartialEq, prost::Message)]
pub struct MetricPoint {
    #[prost(int64, tag = "1")]
    pub ts_ns: i64,
    #[prost(float, tag = "2")]
    pub cpu_pct_avg: f32,
    #[prost(float, tag = "3")]
    pub cpu_pct_max: f32,
    #[prost(float, tag = "4")]
    pub load1: f32,
    #[prost(uint64, tag = "5")]
    pub mem_total: u64,
    #[prost(uint64, tag = "6")]
    pub mem_used: u64,
    #[prost(uint64, tag = "7")]
    pub swap_total: u64,
    #[prost(uint64, tag = "8")]
    pub swap_used: u64,
    #[prost(uint64, tag = "9")]
    pub net_rx_bps: u64,
    #[prost(uint64, tag = "10")]
    pub net_tx_bps: u64,
    #[prost(message, repeated, tag = "11")]
    pub disks: Vec<DiskUsage>,
    #[prost(float, tag = "12")]
    pub steal_pct: f32,
    #[prost(uint32, tag = "13")]
    pub procs: u32,
    /// Pressure (PSI, "some" avg60 in %): wait time for CPU, memory, IO; -1 = not available
    #[prost(float, tag = "14")]
    pub psi_cpu: f32,
    #[prost(float, tag = "15")]
    pub psi_mem: f32,
    #[prost(float, tag = "16")]
    pub psi_io: f32,
    /// Processes with the most CPU time in this minute
    #[prost(message, repeated, tag = "17")]
    pub top: Vec<TopProc>,
    /// Traffic per port (since agent 0.3.0)
    #[prost(message, repeated, tag = "18")]
    pub ports: Vec<PortTraffic>,
    /// 0.9.21: cumulative packet counters (None = not collected / switched off)
    #[prost(message, optional, tag = "19")]
    pub net: Option<NetCounters>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct TopProc {
    #[prost(string, tag = "1")]
    pub comm: String,
    #[prost(float, tag = "2")]
    pub cpu_pct: f32,
    #[prost(uint64, tag = "3")]
    pub rss_kb: u64,
    #[prost(uint32, tag = "4")]
    pub pid: u32,
}

/// Detection in the agent; the central server turns it into an alert (deduplicated)
#[derive(Clone, PartialEq, prost::Message)]
pub struct Detection {
    #[prost(string, tag = "1")]
    pub rule: String,
    /// critical | high | medium | low
    #[prost(string, tag = "2")]
    pub severity: String,
    #[prost(string, tag = "3")]
    pub title: String,
    #[prost(string, tag = "4")]
    pub detail: String,
    #[prost(uint32, tag = "5")]
    pub pid: u32,
    #[prost(string, tag = "6")]
    pub exe: String,
    #[prost(string, repeated, tag = "7")]
    pub proc_chain: Vec<String>,
    /// Key for deduplication in the central server (e.g. destination IP:port + program)
    #[prost(string, tag = "8")]
    pub key: String,
    /// 0.9.20: attack chain as JSON (schema `tyrosec.chain/1`, at most 16 KB; empty = none). Proto3: older receivers skip the field.
    #[prost(string, tag = "9")]
    pub chain: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct DiskUsage {
    #[prost(string, tag = "1")]
    pub mount: String,
    #[prost(uint64, tag = "2")]
    pub total: u64,
    #[prost(uint64, tag = "3")]
    pub used: u64,
    #[prost(uint64, tag = "4")]
    pub inodes_total: u64,
    #[prost(uint64, tag = "5")]
    pub inodes_used: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Lifecycle {
    /// start, stop, backend
    #[prost(string, tag = "1")]
    pub kind: String,
    #[prost(message, optional, tag = "2")]
    pub host: Option<HostInfo>,
    #[prost(string, tag = "3")]
    pub detail: String,
}

/// Report of the compromise check (JSON, see tyrosd-check::Report)
#[derive(Clone, PartialEq, prost::Message)]
pub struct CheckReport {
    #[prost(bytes = "vec", tag = "1")]
    pub json_zstd: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Heartbeat {
    #[prost(uint64, tag = "1")]
    pub last_seq: u64,
    #[prost(uint64, tag = "2")]
    pub spool_bytes: u64,
    #[prost(uint64, tag = "3")]
    pub spool_items: u64,
    #[prost(string, tag = "4")]
    pub backend: String,
    #[prost(string, tag = "5")]
    pub agent_version: String,
    #[prost(uint64, tag = "6")]
    pub uptime_s: u64,
    #[prost(uint64, tag = "7")]
    pub rss_kb: u64,
    /// locally enabled actions (agent.toml `actions`), so the web interface can offer them
    #[prost(string, repeated, tag = "8")]
    pub actions: Vec<String>,
    /// loaded YARA rule pack ("r1", empty = none), rules, memory after loading, last error (since 0.5.0)
    #[prost(string, tag = "9")]
    pub rules_version: String,
    #[prost(uint32, tag = "10")]
    pub rules_count: u32,
    #[prost(uint64, tag = "11")]
    pub rules_rss_kb: u64,
    #[prost(string, tag = "12")]
    pub rules_error: String,
    /// process memory (since 0.6.0): proc connector active, kernel messages lost since start, lookups of exited
    /// processes answered from memory since start
    #[prost(bool, tag = "13")]
    pub proc_tracking: bool,
    #[prost(uint64, tag = "14")]
    pub proc_lost: u64,
    #[prost(uint64, tag = "15")]
    pub proc_recalled: u64,
    /// agent health (since 0.9.12): process starts seen / without readable command line / not evaluated (queue full),
    /// peak memory (VmHWM), panics isolated in parsers, sensor restarts after errors, sensors currently stalled
    /// (comma-separated names)
    #[prost(uint64, tag = "16")]
    pub exec_total: u64,
    #[prost(uint64, tag = "17")]
    pub exec_no_cmdline: u64,
    #[prost(uint64, tag = "18")]
    pub exec_queue_full: u64,
    #[prost(uint64, tag = "19")]
    pub rss_peak_kb: u64,
    #[prost(uint64, tag = "20")]
    pub panics: u64,
    #[prost(uint64, tag = "21")]
    pub sensor_restarts: u64,
    #[prost(string, tag = "22")]
    pub sensors_stalled: String,
    /// wall clock of the agent in Unix milliseconds when the heartbeat was built (since 0.9.17; 0 = not sent). The ingest
    /// compares it with its own clock: the deviation shows a clock that is not synchronized, without any system call.
    #[prost(uint64, tag = "23")]
    pub clock_ms: u64,
    /// of the process starts without command line: those whose process was already gone when the agent read it (since
    /// 0.9.19; 0 = not sent). Rest = alive but without command line (kernel threads, zombies, programs that clear it).
    #[prost(uint64, tag = "24")]
    pub exec_gone: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct HeartbeatAck {
    #[prost(uint32, tag = "1")]
    pub interval_s: u32,
    /// available agent version (empty = no update). The agent only installs
    /// signed, higher versions – the central server cannot force anything.
    #[prost(string, tag = "2")]
    pub update_version: String,
    /// Download base of the release (manifest.json, manifest.json.sig, binaries)
    #[prost(string, tag = "3")]
    pub update_base: String,
    /// The central server requests a compromise check (button in the web interface)
    #[prost(bool, tag = "4")]
    pub run_check: bool,
    /// pending actions (at most a few per heartbeat)
    #[prost(message, repeated, tag = "5")]
    pub actions: Vec<Action>,
    /// current YARA rule pack ("r1") and its base URL (…/rules/r1) – the agent only loads signed, higher packs
    /// from an allowed source (update_sources)
    #[prost(string, tag = "6")]
    pub rules_version: String,
    #[prost(string, tag = "7")]
    pub rules_base: String,
    /// Policy of the central server as JSON (since 0.8.0): {"exec_guard": "off|shadow|enforce"} – applies only
    /// together with the local key of each measure
    #[prost(string, tag = "8")]
    pub policy: String,
    /// decisions on SSH approvals (since 0.9.0)
    #[prost(message, repeated, tag = "9")]
    pub approvals: Vec<ApprovalReply>,
    /// phones registered for this server's account (trusted only after local confirmation)
    #[prost(message, repeated, tag = "10")]
    pub devices: Vec<PairedDevice>,
}

/// Hash chain: SHA-256 over the encoded envelope (computed by the caller,
/// so that this crate stays free of crypto dependencies).
pub fn encode_envelope(e: &Envelope) -> Vec<u8> {
    use prost::Message;
    e.encode_to_vec()
}

/// Login (SSH). Successes individually, failed attempts aggregated per source.
#[derive(Clone, PartialEq, prost::Message)]
pub struct LoginEvent {
    /// ssh
    #[prost(string, tag = "1")]
    pub service: String,
    #[prost(bool, tag = "2")]
    pub success: bool,
    #[prost(string, tag = "3")]
    pub user: String,
    #[prost(string, tag = "4")]
    pub ip: String,
    #[prost(uint32, tag = "5")]
    pub port: u32,
    /// publickey, password, keyboard-interactive/pam, …
    #[prost(string, tag = "6")]
    pub method: String,
    #[prost(string, tag = "7")]
    pub key_type: String,
    /// e.g. SHA256:…
    #[prost(string, tag = "8")]
    pub key_fp: String,
    /// Count (for aggregated failed attempts)
    #[prost(uint32, tag = "9")]
    pub count: u32,
    /// User does not exist
    #[prost(bool, tag = "10")]
    pub invalid_user: bool,
    /// Start of the aggregation window
    #[prost(int64, tag = "11")]
    pub first_ts_ns: i64,
    /// 0.9.15: the user typed a password – method `password`, or `keyboard-interactive` through PAM when sshd's PAM stack
    /// has no one-time-code module (then PAM asks for nothing but the password). Agents before 0.9.15 leave it false;
    /// the central server then only knows `method`.
    #[prost(bool, tag = "12")]
    pub password: bool,
    /// 0.9.20 (chain/1, L5): PID of the sshd session process of the log line (0 = unknown)
    #[prost(uint32, tag = "13")]
    pub session_pid: u32,
    /// 0.9.21: audit session id (0 = unknown). Key together with `boot_id`.
    #[prost(uint64, tag = "14")]
    pub ses: u64,
    /// 0.9.21: audit login uid; only valid with `ses != 0` (0 = root is a value)
    #[prost(int64, tag = "15")]
    pub auid: i64,
    /// 0.9.21: terminal (at most 16 bytes)
    #[prost(string, tag = "16")]
    pub tty: String,
    /// 0.9.21: end of the session (0 = open/unknown). The end is sent as a second LoginEvent.
    #[prost(int64, tag = "17")]
    pub close_ts_ns: i64,
    /// 0.9.21: exit | disconnect | timeout | killed | reboot | unknown
    #[prost(string, tag = "18")]
    pub end_reason: String,
    /// 0.9.21: boot id (32 hex)
    #[prost(string, tag = "19")]
    pub boot_id: String,
}

/// 0.9.21: web traffic of one closed 5-minute bucket (Envelope 21). Limits: at most 32 vhosts + "_other", at most 16 `cls` per
/// vhost, encoded at most 16 KB. Counters of a state other than "ok" are not valid.
#[derive(Clone, PartialEq, prost::Message)]
pub struct WebStats {
    /// bucket start, Unix seconds, multiple of 300 (UTC)
    #[prost(int64, tag = "1")]
    pub start_ts: i64,
    #[prost(uint32, tag = "2")]
    pub span_s: u32,
    #[prost(uint64, tag = "3")]
    pub lines_seen: u64,
    #[prost(uint64, tag = "4")]
    pub lines_parsed: u64,
    #[prost(message, repeated, tag = "5")]
    pub vh: Vec<WebVhost>,
    /// combined | nginx_json | caddy_json | traefik_json | mixed | unknown
    #[prost(string, tag = "6")]
    pub src_format: String,
    #[prost(uint32, tag = "7")]
    pub vh_folded: u32,
    /// bit0 cpu guard tripped, bit1 late lines added to an older bucket
    #[prost(uint32, tag = "8")]
    pub flags: u32,
    /// ok | format_unreadable | cpu_guard
    #[prost(string, tag = "9")]
    pub state: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct WebVhost {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(uint64, tag = "2")]
    pub req: u64,
    /// exactly 7: 2xx, 3xx, 401/403, 404, other 4xx, 5xx, other
    #[prost(uint32, repeated, tag = "3")]
    pub st: Vec<u32>,
    /// exactly 4: GET, POST, HEAD, other
    #[prost(uint32, repeated, tag = "4")]
    pub meth: Vec<u32>,
    #[prost(uint64, tag = "5")]
    pub bytes_out: u64,
    #[prost(uint32, tag = "6")]
    pub uips: u32,
    #[prost(message, repeated, tag = "7")]
    pub cls: Vec<WebCls>,
    /// exactly 6: page, asset, api, login, admin, other
    #[prost(uint32, repeated, tag = "8")]
    pub kind: Vec<u32>,
    /// exactly 4: direct, search, external, empty
    #[prost(uint32, repeated, tag = "9")]
    pub r#ref: Vec<u32>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct WebCls {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(uint32, tag = "2")]
    pub n: u32,
}

/// 0.9.21: cumulative counters (MetricPoint.net). Value fields of a state other than "ok" are 0 and ignored.
#[derive(Clone, PartialEq, prost::Message)]
pub struct NetCounters {
    #[prost(uint64, tag = "1")]
    pub own_drop_pkts: u64,
    #[prost(uint64, tag = "2")]
    pub own_web_drop_pkts: u64,
    #[prost(uint64, tag = "3")]
    pub policy_drop_pkts: u64,
    #[prost(uint64, tag = "4")]
    pub tcp_out_rsts: u64,
    #[prost(uint64, tag = "5")]
    pub tcp_attempt_fails: u64,
    #[prost(uint64, tag = "6")]
    pub udp_no_ports: u64,
    #[prost(uint64, tag = "7")]
    pub epoch: u64,
    /// ok | no_rules | unsupported | off
    #[prost(string, tag = "8")]
    pub own_state: String,
    /// ok | unsupported | off | no_permission
    #[prost(string, tag = "9")]
    pub policy_state: String,
    /// ok | unsupported | off
    #[prost(string, tag = "10")]
    pub snmp_state: String,
}

/// 0.9.21: course of one SSH session (Envelope 20), key (boot_id, ses). Cumulative: a later report replaces an earlier one.
#[derive(Clone, PartialEq, prost::Message)]
pub struct SessionReport {
    #[prost(string, tag = "1")]
    pub boot_id: String,
    #[prost(uint64, tag = "2")]
    pub ses: u64,
    #[prost(int64, tag = "3")]
    pub auid: i64,
    #[prost(string, tag = "4")]
    pub tty: String,
    #[prost(uint32, tag = "5")]
    pub login_pid: u32,
    #[prost(int64, tag = "6")]
    pub start_ts_ns: i64,
    #[prost(int64, tag = "7")]
    pub end_ts_ns: i64,
    #[prost(string, tag = "8")]
    pub end_reason: String,
    #[prost(message, repeated, tag = "9")]
    pub actions: Vec<SessionAction>,
    #[prost(uint32, tag = "10")]
    pub dropped: u32,
    #[prost(bool, tag = "11")]
    pub actions_complete: bool,
    /// audit_id | ppid
    #[prost(string, tag = "12")]
    pub r#match: String,
    #[prost(uint32, tag = "13")]
    pub conf: u32,
    #[prost(bool, tag = "14")]
    pub r#final: bool,
    #[prost(string, tag = "15")]
    pub src_user: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SessionAction {
    #[prost(int64, tag = "1")]
    pub ts_ns: i64,
    /// exec | sudo | su | persist | file | net
    #[prost(string, tag = "2")]
    pub kind: String,
    #[prost(uint32, tag = "3")]
    pub pid: u32,
    #[prost(uint32, tag = "4")]
    pub ppid: u32,
    #[prost(uint32, tag = "5")]
    pub uid: u32,
    #[prost(string, tag = "6")]
    pub prog: String,
    #[prost(string, tag = "7")]
    pub cmd: String,
    #[prost(string, tag = "8")]
    pub target: String,
    #[prost(string, tag = "9")]
    pub sub: String,
    #[prost(uint32, tag = "10")]
    pub flags: u32,
}

/// Server inventory (services, processes, ports, firewall) as JSON (see tyrosd-inventory)
#[derive(Clone, PartialEq, prost::Message)]
pub struct InventoryReport {
    #[prost(bytes = "vec", tag = "1")]
    pub json_zstd: Vec<u8>,
}

#[cfg(test)]
mod chain_compat_tests {
    use super::*;
    use prost::Message;

    /// `Detection` as 0.9.19 knew it (fields 1-8): an older receiver must read what a newer agent sends, and the other way round
    #[derive(Clone, PartialEq, prost::Message)]
    struct OldDetection {
        #[prost(string, tag = "1")]
        rule: String,
        #[prost(string, tag = "2")]
        severity: String,
        #[prost(string, tag = "3")]
        title: String,
        #[prost(string, tag = "4")]
        detail: String,
        #[prost(uint32, tag = "5")]
        pid: u32,
        #[prost(string, tag = "6")]
        exe: String,
        #[prost(string, repeated, tag = "7")]
        proc_chain: Vec<String>,
        #[prost(string, tag = "8")]
        key: String,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct OldLogin {
        #[prost(string, tag = "1")]
        service: String,
        #[prost(string, tag = "4")]
        ip: String,
        #[prost(bool, tag = "12")]
        password: bool,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct OldActionResult {
        #[prost(uint64, tag = "1")]
        id: u64,
        #[prost(bool, tag = "2")]
        ok: bool,
        #[prost(string, tag = "3")]
        message: String,
    }

    #[test]
    fn the_new_fields_are_invisible_to_an_old_receiver_and_optional_for_a_new_one() {
        assert_eq!(PROTOCOL_VERSION, 1, "the protocol version does not change");
        let new = Detection { rule: "chain".into(), severity: "high".into(), title: "t".into(), key: "chain:c-1".into(), chain: "{\"schema\":\"tyrosec.chain/1\"}".into(), ..Default::default() };
        let old = OldDetection::decode(new.encode_to_vec().as_slice()).unwrap();
        assert_eq!((old.rule.as_str(), old.key.as_str()), ("chain", "chain:c-1"));
        // an old agent sends no `chain`: the new receiver sees an empty field
        let back = Detection::decode(old.encode_to_vec().as_slice()).unwrap();
        assert!(back.chain.is_empty() && back.rule == "chain");
        // the same for the login event and the action result
        let l = LoginEvent { service: "ssh".into(), ip: "203.0.113.5".into(), session_pid: 4711, password: true, ..Default::default() };
        let ol = OldLogin::decode(l.encode_to_vec().as_slice()).unwrap();
        assert_eq!((ol.ip.as_str(), ol.password), ("203.0.113.5", true));
        assert_eq!(LoginEvent::decode(ol.encode_to_vec().as_slice()).unwrap().session_pid, 0);
        let a = ActionResult { id: 7, ok: true, message: "m".into(), affects: "both".into() };
        let oa = OldActionResult::decode(a.encode_to_vec().as_slice()).unwrap();
        assert_eq!((oa.id, oa.ok), (7, true));
        assert_eq!(ActionResult::decode(oa.encode_to_vec().as_slice()).unwrap().affects, "");
    }
}

#[cfg(test)]
mod v21_compat_tests {
    use super::*;
    use prost::Message;

    /// Old receiver: knows Envelope bodies up to 19, MetricPoint up to 18, LoginEvent up to 13.
    #[derive(Clone, PartialEq, prost::Message)]
    struct OldEnvelope {
        #[prost(uint64, tag = "1")]
        seq: u64,
        #[prost(int64, tag = "3")]
        ts_ns: i64,
        #[prost(message, optional, tag = "19")]
        ssh: Option<SshApproval>,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    struct OldMetric {
        #[prost(int64, tag = "1")]
        ts_ns: i64,
        #[prost(uint32, tag = "13")]
        procs: u32,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    struct OldLogin13 {
        #[prost(string, tag = "4")]
        ip: String,
        #[prost(uint32, tag = "13")]
        session_pid: u32,
    }

    fn vh() -> WebVhost {
        WebVhost {
            name: "a.lab".into(),
            req: 10,
            st: vec![8, 1, 0, 1, 0, 0, 0],
            meth: vec![8, 2, 0, 0],
            bytes_out: 1234,
            uips: 3,
            cls: vec![WebCls { key: "sqli".into(), n: 2 }],
            kind: vec![5, 3, 1, 1, 0, 0],
            r#ref: vec![6, 1, 1, 2],
        }
    }

    #[test]
    fn new_bodies_roundtrip_and_old_receiver_ignores_them() {
        let ws = WebStats { start_ts: 1_766_300_100, span_s: 300, lines_seen: 11, lines_parsed: 10, vh: vec![vh()], src_format: "combined".into(), state: "ok".into(), ..Default::default() };
        let e = Envelope { seq: 5, ts_ns: 9, body: Some(envelope::Body::WebStats(ws)), ..Default::default() };
        let b = e.encode_to_vec();
        assert_eq!(Envelope::decode(b.as_slice()).unwrap(), e);
        let old = OldEnvelope::decode(b.as_slice()).unwrap();
        assert_eq!((old.seq, old.ts_ns, old.ssh), (5, 9, None), "an old receiver skips body 21");
        let sr = SessionReport { boot_id: "ab".repeat(16), ses: 3, login_pid: 77, actions: vec![SessionAction { kind: "exec".into(), prog: "/bin/ls".into(), ..Default::default() }], r#match: "audit_id".into(), conf: 100, ..Default::default() };
        let e2 = Envelope { seq: 6, ts_ns: 10, body: Some(envelope::Body::SessionReport(sr)), ..Default::default() };
        assert_eq!(Envelope::decode(e2.encode_to_vec().as_slice()).unwrap(), e2);
        assert_eq!(OldEnvelope::decode(e2.encode_to_vec().as_slice()).unwrap().ssh, None);
        // the old SshApproval body 19 stays readable by the new decoder
        let e3 = Envelope { seq: 7, body: Some(envelope::Body::SshApproval(SshApproval::default())), ..Default::default() };
        assert!(matches!(Envelope::decode(e3.encode_to_vec().as_slice()).unwrap().body, Some(envelope::Body::SshApproval(_))));
    }

    #[test]
    fn metric_net_and_login_fields_are_additive() {
        let net = NetCounters { own_drop_pkts: 1300, own_web_drop_pkts: 40, epoch: 2, own_state: "ok".into(), policy_state: "unsupported".into(), snmp_state: "ok".into(), tcp_out_rsts: 5, ..Default::default() };
        let m = MetricPoint { ts_ns: 1, procs: 9, net: Some(net.clone()), ..Default::default() };
        let b = m.encode_to_vec();
        let old = OldMetric::decode(b.as_slice()).unwrap();
        assert_eq!((old.ts_ns, old.procs), (1, 9));
        assert_eq!(MetricPoint::decode(b.as_slice()).unwrap().net, Some(net));
        // an old agent sends no `net`: None, never a zero
        assert_eq!(MetricPoint::decode(old.encode_to_vec().as_slice()).unwrap().net, None);
        let l = LoginEvent { ip: "203.0.113.9".into(), session_pid: 4, ses: 12, auid: 0, tty: "pts/0".into(), close_ts_ns: 99, end_reason: "exit".into(), boot_id: "0".repeat(32), ..Default::default() };
        let ol = OldLogin13::decode(l.encode_to_vec().as_slice()).unwrap();
        assert_eq!((ol.ip.as_str(), ol.session_pid), ("203.0.113.9", 4));
        let back = LoginEvent::decode(ol.encode_to_vec().as_slice()).unwrap();
        assert_eq!((back.ses, back.close_ts_ns, back.tty.as_str(), back.boot_id.as_str()), (0, 0, "", ""));
        let full = LoginEvent::decode(l.encode_to_vec().as_slice()).unwrap();
        assert_eq!((full.ses, full.auid, full.tty.as_str(), full.close_ts_ns, full.end_reason.as_str()), (12, 0, "pts/0", 99, "exit"));
    }

    /// Unknown tags (a future field) in the new messages are tolerated.
    #[test]
    fn unknown_tags_are_tolerated() {
        let mut b = WebStats { start_ts: 300, state: "ok".into(), ..Default::default() }.encode_to_vec();
        prost::encoding::string::encode(99, &"future".to_string(), &mut b);
        let w = WebStats::decode(b.as_slice()).unwrap();
        assert_eq!((w.start_ts, w.state.as_str()), (300, "ok"));
        let mut b2 = SessionReport { ses: 1, ..Default::default() }.encode_to_vec();
        prost::encoding::uint64::encode(77, &5u64, &mut b2);
        assert_eq!(SessionReport::decode(b2.as_slice()).unwrap().ses, 1);
        let mut b3 = NetCounters { epoch: 1, ..Default::default() }.encode_to_vec();
        prost::encoding::string::encode(60, &"x".to_string(), &mut b3);
        assert_eq!(NetCounters::decode(b3.as_slice()).unwrap().epoch, 1);
    }

    /// The tags are frozen by the contract (agent/proto/tyrosd.proto): the wire bytes of known messages are pinned.
    #[test]
    fn tags_are_frozen() {
        assert_eq!(WebCls { key: "x".into(), n: 7 }.encode_to_vec(), vec![0x0a, 1, b'x', 0x10, 7]);
        assert_eq!(NetCounters { own_drop_pkts: 1, snmp_state: "ok".into(), ..Default::default() }.encode_to_vec(), vec![0x08, 1, 0x52, 2, b'o', b'k']);
        assert_eq!(WebVhost { r#ref: vec![1, 2, 3, 4], ..Default::default() }.encode_to_vec()[0], 0x4a, "ref = tag 9, packed");
        assert_eq!(SessionReport { r#final: true, ..Default::default() }.encode_to_vec(), vec![0x70, 1], "final = tag 14");
        let e = Envelope { body: Some(envelope::Body::WebStats(WebStats::default())), ..Default::default() }.encode_to_vec();
        assert_eq!(e, vec![0xaa, 0x01, 0x00], "body 21");
    }
}
