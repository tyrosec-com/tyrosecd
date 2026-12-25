//! Connection table of the helper (stage T1): turns the event stream from the kernel side into parsed requests.
//!
//! Events are plain data: one piece of one `SSL_read`/`SSL_write` call. Reassembly keeps every connection inside
//! hard limits; a connection that cannot be followed (lost events, protocol not supported, malformed input) is marked
//! unreadable and dropped from judging - it is counted, never guessed.

use crate::h2;
use crate::http1::{self, Request, Stream};
use serde::Serialize;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// size of the event header written by the BPF program (`struct ev_hdr`)
pub const HDR: usize = 72;
/// pieces per call in the kernel program: 16 x 4095 bytes
pub const CALL_COPY_MAX: u64 = 16 * 4095;
/// hard limit of what one connection may hold (frame/line buffer, open streams, HPACK table, partial body); above it the
/// connection is given up and counted
pub const MAX_CONN_BYTES: usize = 384 * 1024;
/// memory of a connection entry itself (struct, map slot)
const CONN_OVERHEAD: usize = 512;
pub const MAX_TOTAL_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_CONNS: usize = 4096;
pub const IDLE_SECS: i64 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    Write,
    Read,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Ev<'a> {
    pub ts_ns: u64,
    pub ssl: u64,
    pub pid: u32,
    pub tid: u32,
    pub fd: i32,
    pub full_len: u32,
    pub dir: Dir,
    pub off: u32,
    pub seq: u32,
    pub peer: Option<IpAddr>,
    pub dport: u16,
    pub data: &'a [u8],
}

fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_ne_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64le(b: &[u8], o: usize) -> u64 {
    u64::from_ne_bytes(b[o..o + 8].try_into().unwrap())
}

/// Decode one ring buffer record. Anything that does not fit the layout is refused (never trusted: the length field is
/// checked against the record).
pub fn decode(b: &[u8]) -> Option<Ev<'_>> {
    if b.len() < HDR {
        return None;
    }
    let len = u32le(b, 28) as usize;
    if len > b.len() - HDR || len > 4095 {
        return None;
    }
    let dir = match b[36] {
        1 => Dir::Write,
        2 => Dir::Read,
        _ => return None,
    };
    let fam = u16::from_ne_bytes([b[66], b[67]]);
    let peer = match fam {
        2 => Some(IpAddr::V4(Ipv4Addr::new(b[48], b[49], b[50], b[51]))),
        10 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&b[48..64]);
            let v6 = Ipv6Addr::from(a);
            // dual-stack listeners (Apache) show IPv4 clients as ::ffff:a.b.c.d
            Some(match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            })
        }
        _ => None,
    };
    Some(Ev {
        ts_ns: u64le(b, 0),
        ssl: u64le(b, 8),
        pid: u32le(b, 16),
        tid: u32le(b, 20),
        fd: u32le(b, 24) as i32,
        full_len: u32le(b, 32),
        dir,
        off: u32le(b, 40),
        seq: u32le(b, 44),
        peer,
        dport: u16::from_ne_bytes([b[64], b[65]]),
        data: &b[HDR..HDR + len],
    })
}

/// Counters, all additive (names as in the plan)
#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct Stats {
    pub tls_events: u64,
    pub tls_bytes: u64,
    pub tls_truncated: u64,
    pub tls_gap_conns: u64,
    pub tls_reqs_parsed: u64,
    pub tls_reqs_unparsable: u64,
    pub tls_conns_seen: u64,
    pub tls_conns_unreadable: u64,
    pub tls_conns_h2: u64,
    pub tls_conns_other: u64,
    pub tls_evicted: u64,
    pub tls_bad_events: u64,
    pub tls_resp_status: u64,
    pub tls_reqs_h2: u64,
    /// requests not judged because the judging time budget of that second was used up (shown, never hidden)
    pub tls_reqs_skipped_budget: u64,
    pub tls_h2_streams_dropped: u64,
    /// connections whose start the sensor did not see (first event is not call number 1, or no call number at all)
    pub tls_conns_preexisting: u64,
    /// request heads that broke the grammar (control bytes, bare LF, too long, HTTP/2 rule breaks) and were judged leniently:
    /// each one is a place where an attacker tried (or a broken client sent) something a strict reader would have lost
    pub tls_reqs_lenient: u64,
    /// heads judged before their body was complete (so a body that never comes cannot hide the head)
    pub tls_heads_early: u64,
    /// connections given up because they held more than `MAX_CONN_BYTES`
    pub tls_conns_over_budget: u64,
    /// requests (bodies) cut at the size limit of the parser
    pub tls_bodies_truncated: u64,
    /// bodies not judged because the judging time budget of that second was used up (their heads were judged first)
    pub tls_bodies_skipped_budget: u64,
    /// lost calls between two HTTP/1 requests: the connection was followed on
    pub tls_gaps_resumed: u64,
    /// HTTP/2 connections given up because a header block did not fit the decoding cost budget (connection or helper): a gap,
    /// counted; the helper itself is never stopped by it
    pub tls_h2_cost_gaps: u64,
    /// bodies longer than both windows (start 64 KiB + tail 16 KiB): the bytes in between were not looked at, so a payload hidden there is not found
    pub tls_payload_beyond_window: u64,
    /// `HTTP/1.1 101` at the start of a write that was not the response to an upgrade request (ignored: the connection stays readable)
    pub tls_resp_101_ignored: u64,
    /// requests over the judging budget that were judged all the same because the pre-check found attack patterns in them
    pub tls_reqs_priority_judged: u64,
    /// bytes of decoded HTTP/2 header data (what the cost budget is spent on)
    pub tls_h2_decoded_bytes: u64,
}

enum Proto {
    Unknown,
    H1(Stream),
    H2(h2::Conn),
    /// not followed: `reason` is one of `h2`, `upgrade`, `parse`, `gap`, `other`
    #[allow(dead_code)]
    Dead(&'static str),
}

struct Conn {
    proto: Proto,
    peer: Option<IpAddr>,
    fd: i32,
    last_seq: u32,
    last_seen: i64,
    /// the status code of the newest response (for the next findings of this connection)
    status: Option<u16>,
    /// read call in progress: (end offset seen so far, whether a gap was already reported)
    call_end: u64,
    /// write calls seen (the HTTP/2 settings of the server are read from the first few only)
    writes: u32,
    /// write calls since the last read call (the first one after a request is its response)
    resp_writes: u32,
}

pub struct Table {
    conns: HashMap<(u32, u64), Conn>,
    pub stats: Stats,
    total: usize,
}

/// A request with its connection facts
#[derive(Debug, Clone, PartialEq)]
pub struct Done {
    pub req: Request,
    pub peer: Option<IpAddr>,
    pub pid: u32,
    /// status code of the previous response on this connection (the response to THIS request comes later)
    pub status: Option<u16>,
}

impl Default for Table {
    fn default() -> Self {
        Self::new()
    }
}

impl Table {
    pub fn new() -> Self {
        Table { conns: HashMap::new(), stats: Stats::default(), total: 0 }
    }

    pub fn len(&self) -> usize {
        self.conns.len()
    }
    pub fn is_empty(&self) -> bool {
        self.conns.is_empty()
    }
    pub fn held(&self) -> usize {
        self.total + self.conns.len() * CONN_OVERHEAD
    }

    fn recount(&mut self) {
        self.total = self
            .conns
            .values()
            .map(|c| match &c.proto {
                Proto::H1(s) => s.held(),
                Proto::H2(h) => h.held(),
                _ => 0,
            })
            .sum();
    }

    /// Lost events reported by the kernel side (ring buffer full). A connection that carries call numbers shows the loss by
    /// itself (the number jumps on its next event); only connections without numbers (the kernel could not name them) have
    /// no such check and are given up now.
    pub fn lost_events(&mut self) {
        for c in self.conns.values_mut() {
            if c.last_seq == 0 && !matches!(c.proto, Proto::Dead(_)) {
                c.proto = Proto::Dead("gap");
                self.stats.tls_gap_conns += 1;
                self.stats.tls_conns_unreadable += 1;
            }
        }
        self.recount();
    }

    /// Drop everything held (memory over the limit); counted as evicted
    pub fn shed(&mut self) -> usize {
        let n = self.conns.len();
        self.stats.tls_evicted += n as u64;
        self.conns.clear();
        self.conns.shrink_to(64);
        self.total = 0;
        n
    }

    fn dead(stats: &mut Stats, c: &mut Conn, why: &'static str) {
        if !matches!(c.proto, Proto::Dead(_)) {
            stats.tls_conns_unreadable += 1;
            match why {
                "gap" => stats.tls_gap_conns += 1,
                "h2" => stats.tls_conns_h2 += 1,
                "other" => stats.tls_conns_other += 1,
                _ => {}
            }
        }
        c.proto = Proto::Dead(why);
    }

    /// Process one event; completed requests are appended to `out`.
    pub fn event(&mut self, ev: &Ev<'_>, now: i64, out: &mut Vec<Done>) {
        let key = (ev.pid, ev.ssl);
        let held = |t: &Table| t.conns.get(&key).map_or(0, |c| match &c.proto { Proto::H1(s) => s.held(), Proto::H2(h) => h.held(), _ => 0 });
        let before = held(self);
        self.event_inner(ev, now, out);
        let mut after = held(self);
        if after > MAX_CONN_BYTES {
            // hard limit per connection: a peer that makes the reader hold more than this is not followed any further
            if let Some(c) = self.conns.get_mut(&key) {
                Self::dead(&mut self.stats, c, "budget");
                self.stats.tls_conns_over_budget += 1;
            }
            after = 0;
        }
        self.total = (self.total + after).saturating_sub(before);
        if self.total + self.conns.len() * CONN_OVERHEAD > MAX_TOTAL_BYTES {
            self.recount();
            while self.total + self.conns.len() * CONN_OVERHEAD > MAX_TOTAL_BYTES {
                if !self.evict_biggest() {
                    break;
                }
            }
        }
    }

    fn event_inner(&mut self, ev: &Ev<'_>, now: i64, out: &mut Vec<Done>) {
        self.stats.tls_events += 1;
        self.stats.tls_bytes += ev.data.len() as u64;
        let key = (ev.pid, ev.ssl);
        if !self.conns.contains_key(&key) {
            if self.conns.len() >= MAX_CONNS {
                self.evict(now);
            }
            self.stats.tls_conns_seen += 1;
            if ev.seq != 1 {
                self.stats.tls_conns_preexisting += 1;
            }
            self.conns.insert(key, Conn { proto: Proto::Unknown, peer: ev.peer, fd: ev.fd, last_seq: 0, last_seen: now, status: None, call_end: 0, writes: 0, resp_writes: 0 });
        }
        let c = self.conns.get_mut(&key).unwrap();
        c.last_seen = now;

        // SSL objects are reused: a new socket (fd or peer) or a counter that starts over is a new connection
        let reused = (ev.seq == 1 && c.last_seq > 1) || (ev.fd >= 0 && c.fd >= 0 && ev.fd != c.fd) || (ev.peer.is_some() && c.peer.is_some() && ev.peer != c.peer);
        if reused {
            self.stats.tls_conns_seen += 1;
            *c = Conn { proto: Proto::Unknown, peer: ev.peer, fd: ev.fd, last_seq: 0, last_seen: now, status: None, call_end: 0, writes: 0, resp_writes: 0 };
        }
        if c.peer.is_none() {
            c.peer = ev.peer;
        }
        if c.fd < 0 {
            c.fd = ev.fd;
        }
        // lost events: the sequence per SSL object must count up by one (pieces of one call share the number)
        if ev.seq != 0 {
            if c.last_seq != 0 && ev.seq != c.last_seq && ev.seq != c.last_seq.wrapping_add(1) && !matches!(c.proto, Proto::Dead(_)) {
                // calls were lost (shed in the kernel, ring buffer full). A HTTP/1 connection between two requests goes on: the
                // lost calls were whole requests unless the next bytes are garbage, then the parser ends it itself. Everything
                // else (inside a head or body, HTTP/2) cannot be followed any more.
                match &c.proto {
                    Proto::H1(s) if s.idle() => self.stats.tls_gaps_resumed += 1,
                    _ => Self::dead(&mut self.stats, c, "gap"),
                }
            }
            c.last_seq = ev.seq;
        }

        match ev.dir {
            Dir::Write => {
                if ev.off == 0 {
                    c.writes = c.writes.saturating_add(1);
                    c.resp_writes = c.resp_writes.saturating_add(1);
                    // the server's SETTINGS come first; a reflected body later on must not be read as HTTP/2 frames (review N2)
                    if let Proto::H2(h) = &mut c.proto {
                        if c.writes <= 4 {
                            h.server_bytes(ev.data);
                        }
                    }
                    if let Some(s) = http1::status_line(ev.data) {
                        c.status = Some(s);
                        self.stats.tls_resp_status += 1;
                        // only the server's answer ends HTTP/1.1 on this connection: a request that merely carries an
                        // `Upgrade` header (ignored by a server without that protocol) does not
                        // ...and only as the FIRST write after a request that asked for it (Upgrade header, CONNECT): a later write that merely
                        // begins with the same bytes (a file served by the application, a reflected text) is no switch of protocol (review F6)
                        if s == 101 {
                            if let Proto::H1(st) = &mut c.proto {
                                if !(st.upgrade_asked() && c.resp_writes == 1) {
                                    self.stats.tls_resp_101_ignored += 1;
                                    return;
                                }
                                st.upgraded();
                                c.proto = Proto::Dead("upgrade");
                                self.stats.tls_conns_other += 1;
                            }
                        }
                    }
                }
                return;
            }
            Dir::Read => {}
        }

        if ev.off == 0 {
            c.resp_writes = 0; // the next write is the first one after this read
        }
        if matches!(c.proto, Proto::Dead(_)) {
            return;
        }
        if ev.off == 0 {
            c.call_end = 0;
        }
        if matches!(c.proto, Proto::Unknown) {
            if ev.off != 0 {
                Self::dead(&mut self.stats, c, "gap");
                return;
            }
            c.proto = if ev.data.starts_with(b"PRI * HTTP/2") {
                self.stats.tls_conns_h2 += 1;
                Proto::H2(h2::Conn::new())
            } else if looks_like_request(ev.data) {
                Proto::H1(Stream::new())
            } else {
                Self::dead(&mut self.stats, c, "other");
                return;
            };
        }
        let mut reqs: Vec<Request> = Vec::new();
        let mut kill: Option<&'static str> = None;
        // a piece that does not start where the previous one ended lost bytes in between
        let lost_before = (ev.off as u64).saturating_sub(c.call_end);
        // the call was longer than what the kernel side copies: the missing bytes are a known gap
        let call_end = ev.off as u64 + ev.data.len() as u64;
        let lost_after = if call_end >= CALL_COPY_MAX.min(ev.full_len as u64) && (ev.full_len as u64) > call_end { ev.full_len as u64 - call_end } else { 0 };
        match &mut c.proto {
            Proto::H1(s) => {
                if lost_before > 0 {
                    if let Some(r) = s.gap(lost_before) {
                        reqs.push(r);
                    }
                }
                if s.feed(ev.data, &mut reqs).is_err() {
                    self.stats.tls_reqs_unparsable += 1;
                    kill = Some("parse");
                }
                if kill.is_none() && lost_after > 0 {
                    self.stats.tls_truncated += 1;
                    if let Some(r) = s.gap(lost_after) {
                        reqs.push(r);
                    }
                }
                // heads judged ahead of their body come first
                let mut early = s.take_early();
                self.stats.tls_heads_early += early.len() as u64;
                self.stats.tls_reqs_lenient += std::mem::take(&mut s.lenient_heads);
                early.append(&mut reqs);
                reqs = early;
                if s.is_dead() && kill.is_none() {
                    kill = Some("gap");
                }
            }
            Proto::H2(h) => {
                if lost_before > 0 {
                    h.gap(lost_before, &mut reqs);
                }
                if h.feed(ev.data, &mut reqs).is_err() {
                    if h.cost_gaps > 0 {
                        // over the decoding cost budget: a gap (counted as such), not a protocol error
                        kill = Some("gap");
                    } else {
                        self.stats.tls_reqs_unparsable += 1;
                        kill = Some("parse");
                    }
                }
                self.stats.tls_h2_cost_gaps += std::mem::take(&mut h.cost_gaps);
                self.stats.tls_h2_decoded_bytes += std::mem::take(&mut h.decoded_bytes);
                if kill.is_none() && lost_after > 0 {
                    self.stats.tls_truncated += 1;
                    h.gap(lost_after, &mut reqs);
                }
                self.stats.tls_h2_streams_dropped += std::mem::take(&mut h.streams_dropped);
                self.stats.tls_reqs_unparsable += std::mem::take(&mut h.requests_unparsable);
                self.stats.tls_reqs_lenient += std::mem::take(&mut h.requests_lenient);
                let mut early = h.take_early();
                self.stats.tls_heads_early += early.len() as u64;
                early.append(&mut reqs);
                reqs = early;
                if h.is_dead() && kill.is_none() {
                    kill = Some("gap");
                }
            }
            _ => {}
        }
        c.call_end = if lost_after > 0 { ev.full_len as u64 } else { call_end };
        for mut r in reqs {
            r.seal();
            if r.body_unseen > 0 {
                self.stats.tls_payload_beyond_window += 1;
            }
            if r.head_judged && r.body.is_empty() && !r.body_truncated {
                continue; // a body that turned out empty: nothing left to judge
            }
            if r.body_truncated {
                self.stats.tls_bodies_truncated += 1;
            }
            if !r.head_judged {
                self.stats.tls_reqs_parsed += 1;
                if r.minor == 2 {
                    self.stats.tls_reqs_h2 += 1;
                }
            }
            out.push(Done { req: r, peer: c.peer, pid: ev.pid, status: c.status });
        }
        if let Some(why) = kill {
            Self::dead(&mut self.stats, c, why);
        }
    }

    fn evict_biggest(&mut self) -> bool {
        let k = self.conns.iter().max_by_key(|(_, c)| match &c.proto { Proto::H1(s) => s.held(), Proto::H2(h) => h.held(), _ => 0 }).map(|(k, _)| *k);
        if let Some(k) = k {
            self.conns.remove(&k);
            self.stats.tls_evicted += 1;
            self.recount();
            return true;
        }
        false
    }

    /// remove idle connections; if still full, the oldest quarter
    pub fn evict(&mut self, now: i64) {
        let before = self.conns.len();
        self.conns.retain(|_, c| now - c.last_seen < IDLE_SECS);
        if self.conns.len() >= MAX_CONNS {
            let mut v: Vec<((u32, u64), i64)> = self.conns.iter().map(|(k, c)| (*k, c.last_seen)).collect();
            v.sort_by_key(|x| x.1);
            for (k, _) in v.into_iter().take(MAX_CONNS / 4) {
                self.conns.remove(&k);
            }
        }
        self.stats.tls_evicted += (before - self.conns.len()) as u64;
        self.recount();
    }
}

/// does this look like the start of an HTTP/1 request line: `TOKEN SP /...`
pub fn looks_like_request(d: &[u8]) -> bool {
    let sp = match d.iter().position(|b| *b == b' ') {
        Some(p) if (1..=32).contains(&p) => p,
        _ => return false,
    };
    d[..sp].iter().all(|b| b.is_ascii_uppercase()) && d.get(sp + 1).is_some_and(|b| *b == b'/' || *b == b'*' || b.is_ascii_alphabetic())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn mk(ssl: u64, seq: u32, dir: Dir, off: u32, full: u32, data: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; HDR];
        b[8..16].copy_from_slice(&ssl.to_ne_bytes());
        b[16..20].copy_from_slice(&7u32.to_ne_bytes());
        b[24..28].copy_from_slice(&9i32.to_ne_bytes());
        b[28..32].copy_from_slice(&(data.len() as u32).to_ne_bytes());
        b[32..36].copy_from_slice(&full.to_ne_bytes());
        b[36] = if dir == Dir::Write { 1 } else { 2 };
        b[40..44].copy_from_slice(&off.to_ne_bytes());
        b[44..48].copy_from_slice(&seq.to_ne_bytes());
        b[48..52].copy_from_slice(&[198, 51, 100, 7]);
        b[66..68].copy_from_slice(&2u16.to_ne_bytes());
        b[64..66].copy_from_slice(&50000u16.to_ne_bytes());
        b.extend_from_slice(data);
        b
    }

    fn feed(t: &mut Table, rec: &[u8], out: &mut Vec<Done>) {
        let ev = decode(rec).expect("decode");
        t.event(&ev, 100, out);
    }

    #[test]
    fn decode_refuses_bad_records() {
        assert!(decode(&[0u8; 10]).is_none());
        let mut r = mk(1, 1, Dir::Read, 0, 5, b"hello");
        r[28..32].copy_from_slice(&9999u32.to_ne_bytes());
        assert!(decode(&r).is_none());
        let mut r = mk(1, 1, Dir::Read, 0, 5, b"hello");
        r[36] = 7;
        assert!(decode(&r).is_none());
        let ok = mk(1, 1, Dir::Read, 0, 5, b"hello");
        let e = decode(&ok).unwrap();
        assert_eq!(e.peer, Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))));
        assert_eq!(e.dport, 50000);
    }

    #[test]
    fn request_across_calls_and_status() {
        let mut t = Table::new();
        let mut out = Vec::new();
        feed(&mut t, &mk(1, 1, Dir::Read, 0, 30, b"POST /a HTTP/1.1\r\nContent-Len"), &mut out);
        feed(&mut t, &mk(1, 2, Dir::Read, 0, 25, b"gth: 3\r\n\r\nabcGET /b HTTP/1.1"), &mut out);
        // the head is handed out at once, the body (slim head + body) when it is complete
        assert_eq!(out.len(), 2);
        assert!(out[0].req.body_follows && out[0].req.body.is_empty());
        assert!(out[1].req.head_judged);
        assert_eq!(out[1].req.body, b"abc");
        feed(&mut t, &mk(1, 3, Dir::Write, 0, 17, b"HTTP/1.1 200 OK\r\n\r\n"), &mut out);
        feed(&mut t, &mk(1, 4, Dir::Read, 0, 4, b"\r\n\r\n"), &mut out);
        assert_eq!(out.len(), 3);
        assert_eq!(out[2].req.target, "/b");
        assert_eq!(out[2].status, Some(200));
        assert_eq!(t.stats.tls_reqs_parsed, 2);
    }

    #[test]
    fn lost_event_marks_connection() {
        let mut t = Table::new();
        let mut out = Vec::new();
        feed(&mut t, &mk(1, 1, Dir::Read, 0, 12, b"POST /a HTTP"), &mut out);
        feed(&mut t, &mk(1, 3, Dir::Read, 0, 6, b"/1.1\r\n"), &mut out); // seq 2 lost
        assert_eq!(t.stats.tls_gap_conns, 1);
        feed(&mut t, &mk(1, 4, Dir::Read, 0, 4, b"\r\n\r\n"), &mut out);
        assert!(out.is_empty());
        // SSL pointer reused for a new connection: counter starts over
        feed(&mut t, &mk(1, 1, Dir::Read, 0, 28, b"GET /new HTTP/1.1\r\n\r\nXXXXXXXXXX"), &mut out);
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn long_call_is_a_known_gap() {
        // body of 100 000 bytes announced, one call of 100 000 delivered 65 520 bytes only
        let mut t = Table::new();
        let mut out = Vec::new();
        let head = b"POST /u HTTP/1.1\r\nContent-Length: 100000\r\n\r\n";
        let total = 100_000 + head.len();
        let mut call: Vec<u8> = head.to_vec();
        call.extend(std::iter::repeat(b'A').take(CALL_COPY_MAX as usize - head.len()));
        let mut off = 0usize;
        for piece in call.chunks(4095) {
            feed(&mut t, &mk(5, 1, Dir::Read, off as u32, total as u32, piece), &mut out);
            off += piece.len();
        }
        assert_eq!(t.stats.tls_truncated, 1);
        // the next call carries the next request and must parse
        feed(&mut t, &mk(5, 2, Dir::Read, 0, 19, b"GET /n HTTP/1.1\r\n\r\n"), &mut out);
        assert_eq!(out.len(), 3, "{:?}", t.stats);
        assert!(out[1].req.body_truncated);
        assert_eq!(out[2].req.target, "/n");
    }

    #[test]
    fn h2_is_followed_and_garbage_is_counted() {
        let mut t = Table::new();
        let mut out = Vec::new();
        feed(&mut t, &mk(2, 1, Dir::Read, 0, 24, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), &mut out);
        feed(&mut t, &mk(3, 1, Dir::Read, 0, 6, b"\x16\x03\x01\x00\x10\x01"), &mut out);
        assert!(out.is_empty());
        assert_eq!(t.stats.tls_conns_h2, 1);
        assert_eq!(t.stats.tls_conns_other, 1);
        assert_eq!(t.stats.tls_conns_unreadable, 1);
    }

    #[test]
    fn memory_stays_bounded() {
        let mut t = Table::new();
        let mut out = Vec::new();
        // many connections, each with an incomplete head
        for i in 0..(MAX_CONNS as u64 * 2) {
            feed(&mut t, &mk(i + 100, 1, Dir::Read, 0, 20, b"POST /x HTTP/1.1\r\nA: "), &mut out);
        }
        assert!(t.len() <= MAX_CONNS);
        assert!(t.held() <= MAX_TOTAL_BYTES);
        // idle removal
        t.evict(100 + IDLE_SECS + 1);
        assert_eq!(t.len(), 0);
    }

    /// a shed flood must not blind the long-lived connections for good: between two requests the reading goes on
    #[test]
    fn a_lost_call_between_requests_does_not_end_a_http1_connection() {
        let mut t = Table::new();
        let mut out = Vec::new();
        feed(&mut t, &mk(1, 1, Dir::Read, 0, 19, b"GET /a HTTP/1.1\r\n\r\n"), &mut out);
        // call 2 (a whole request) was shed in the kernel
        feed(&mut t, &mk(1, 3, Dir::Read, 0, 19, b"GET /c HTTP/1.1\r\n\r\n"), &mut out);
        assert_eq!(out.len(), 2, "{:?}", t.stats);
        assert_eq!(out[1].req.target, "/c");
        assert_eq!(t.stats.tls_gaps_resumed, 1);
        assert_eq!(t.stats.tls_gap_conns, 0);
        // inside a head the position is lost: the connection ends
        feed(&mut t, &mk(1, 4, Dir::Read, 0, 12, b"POST /d HTTP"), &mut out);
        feed(&mut t, &mk(1, 6, Dir::Read, 0, 6, b"/1.1\r\n"), &mut out);
        assert_eq!(t.stats.tls_gap_conns, 1);
    }

    #[test]
    fn lost_events_from_kernel_end_only_connections_without_call_numbers() {
        let mut t = Table::new();
        let mut out = Vec::new();
        feed(&mut t, &mk(1, 1, Dir::Read, 0, 10, b"POST /a HT"), &mut out); // numbered: shows a loss by itself
        feed(&mut t, &mk(2, 0, Dir::Read, 0, 10, b"POST /b HT"), &mut out); // no number
        t.lost_events();
        assert_eq!(t.stats.tls_gap_conns, 1);
        // the numbered one notices when its next event jumps
        feed(&mut t, &mk(1, 3, Dir::Read, 0, 3, b"TP "), &mut out);
        assert_eq!(t.stats.tls_gap_conns, 2);
    }

    #[test]
    fn shed_drops_everything_and_counts() {
        let mut t = Table::new();
        let mut out = Vec::new();
        for i in 0..10 {
            feed(&mut t, &mk(i + 1, 1, Dir::Read, 0, 10, b"POST /a HT"), &mut out);
        }
        assert_eq!(t.shed(), 10);
        assert_eq!(t.len(), 0);
        assert_eq!(t.stats.tls_evicted, 10);
        assert_eq!(t.held(), 0);
    }
}

#[cfg(test)]
mod v6_tests {
    use super::*;

    #[test]
    fn v4_mapped_peers_are_plain_v4() {
        let mut r = tests::mk(1, 1, Dir::Read, 0, 3, b"abc");
        r[66..68].copy_from_slice(&10u16.to_ne_bytes());
        r[48..64].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 203, 0, 113, 9]);
        assert_eq!(decode(&r).unwrap().peer, Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))));
        r[48..64].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert!(matches!(decode(&r).unwrap().peer, Some(IpAddr::V6(_))));
    }
}

#[cfg(test)]
mod amplification {
    use super::tests::mk;
    use super::*;
    use crate::h2::tests::{frame, preface_and_settings};

    /// review H1: one 3.8 KB table entry referenced 8 times in each of 127 open streams, on 40 connections
    fn attack_records(ssl: u64) -> Vec<Vec<u8>> {
        let mut raw = preface_and_settings();
        let big = "v".repeat(3800);
        // stream 1: inserts (x-big: vvv...) with incremental indexing (index 62), closed at once
        let mut b = vec![0x82, 0x84 + 0x00, 0x86]; // :method GET, :path /, :scheme http
        b.extend_from_slice(&[0x40, 5]);
        b.extend_from_slice(b"x-big");
        b.push(0x7f); // value length: 7-bit prefix, 3800 = 127 + 3673
        let mut rest = 3800 - 127;
        while rest >= 128 {
            b.push((rest % 128) as u8 | 0x80);
            rest /= 128;
        }
        b.push(rest as u8);
        b.extend_from_slice(big.as_bytes());
        raw.extend(frame(1, 0x5, 1, &b));
        // 127 streams without END_STREAM, each with 8 one-byte references to the table entry
        for i in 0..127u32 {
            let mut h = vec![0x83, 0x84, 0x86]; // POST, /, http
            h.extend(std::iter::repeat(0x80 | 62).take(8));
            raw.extend(frame(1, 0x4, 3 + 2 * i, &h));
        }
        let mut recs = Vec::new();
        let (mut seq, mut off_total) = (1u32, 0usize);
        for piece in raw.chunks(4000) {
            recs.push(mk(ssl, seq, Dir::Read, 0, piece.len() as u32, piece));
            seq += 1;
            off_total += piece.len();
        }
        let _ = off_total;
        recs
    }

    #[test]
    fn h2_memory_matches_what_the_budget_counts() {
        let mut t = Table::new();
        let mut out = Vec::new();
        let before = crate::testalloc::live();
        let recs: Vec<Vec<Vec<u8>>> = (0..40).map(|i| attack_records(1000 + i)).collect();
        let wire: usize = recs.iter().flatten().map(|r| r.len() - HDR).sum();
        let base = crate::testalloc::live();
        for conn in &recs {
            for r in conn {
                let ev = decode(r).unwrap();
                t.event(&ev, 100, &mut out);
                out.clear(); // the pipeline judges and drops what comes out after every record
            }
        }
        let real = (crate::testalloc::live() - base).max(0) as usize;
        eprintln!("REV-H1: wire {} B on 40 connections, held() {} B, real allocation {} B (before building input {before})", wire, t.held(), real);
        assert!(t.held() <= MAX_TOTAL_BYTES, "budget exceeded: {}", t.held());
        // what is really allocated must not exceed twice what is counted (plus slack for the table itself)
        assert!(real <= 2 * t.held() + 256 * 1024, "real {real} B vs counted {} B", t.held());
        assert!(real <= 2 * MAX_TOTAL_BYTES, "real {real} B");
    }
}

/// review N2: only the first write calls of an HTTP/2 connection are read as the server's settings; a body that is reflected
/// later must not be able to shrink the table of its own connection (which would end the reading)
#[cfg(test)]
mod late_settings {
    use super::tests::mk;
    use super::*;
    use crate::h2::tests::{frame, preface_and_settings};

    fn settings_table_size_0() -> Vec<u8> {
        let mut s = vec![0, 1];
        s.extend_from_slice(&0u32.to_be_bytes());
        frame(4, 0, 0, &s)
    }

    fn run(settings_at_write: u32) -> Stats {
        let mut t = Table::new();
        let mut out = Vec::new();
        let mut seq = 1;
        let pre = preface_and_settings();
        let ev = |t: &mut Table, out: &mut Vec<Done>, rec: Vec<u8>| t.event(&decode(&rec).unwrap(), 100, out);
        ev(&mut t, &mut out, mk(1, seq, Dir::Read, 0, pre.len() as u32, &pre));
        for w in 1..=6u32 {
            seq += 1;
            let d = if w == settings_at_write { settings_table_size_0() } else { b"filler".to_vec() };
            ev(&mut t, &mut out, mk(1, seq, Dir::Write, 0, d.len() as u32, &d));
        }
        seq += 1;
        let upd = frame(1, 0x5, 1, &[0x3f, 0x45, 0x82]); // table size update to 100, then ":method GET"
        ev(&mut t, &mut out, mk(1, seq, Dir::Read, 0, upd.len() as u32, &upd));
        t.stats.clone()
    }

    #[test]
    fn settings_count_only_at_the_start() {
        assert_eq!(run(1).tls_conns_unreadable, 1, "an early SETTINGS frame is honoured: the later size update is refused");
        assert_eq!(run(6).tls_conns_unreadable, 0, "the same bytes in the sixth write are only a body");
    }
}
