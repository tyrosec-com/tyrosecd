//! HPACK decoder (RFC 7541) for HTTP/2 request headers (stage T2). Own implementation: no new dependency, tables
//! generated from the RFC text (`hpack_tables.rs`), tests from the RFC's own examples (Appendix C).
//!
//! The bytes are the attacker's: every length is limited, the Huffman decoder never allocates beyond `MAX_STRING`, an
//! error is final for the connection (the shared table state cannot be repaired).

use crate::hpack_tables::{HUFFMAN, STATIC};
use std::collections::VecDeque;
use std::sync::OnceLock;

pub const MAX_STRING: usize = 16 * 1024;
pub const MAX_LIST_BYTES: usize = 32 * 1024;
pub const MAX_FIELDS: usize = 200;
/// largest dynamic table size accepted from `SETTINGS_HEADER_TABLE_SIZE`
pub const MAX_TABLE: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Truncated,
    Integer,
    Index,
    Huffman,
    TooLarge,
    TableSize,
    /// the decoded size went over what the caller may spend (cost budget); the table state is lost, the connection ends
    Budget,
}

// ---- Huffman decoding tree -------------------------------------------------------------------------------------

struct Tree {
    /// node = [child for bit 0, child for bit 1]; 0 = none; leaves are `0x8000_0000 | symbol`
    nodes: Vec<[u32; 2]>,
}

fn tree() -> &'static Tree {
    static T: OnceLock<Tree> = OnceLock::new();
    T.get_or_init(|| {
        let mut nodes: Vec<[u32; 2]> = vec![[0, 0]];
        for (sym, (code, len)) in HUFFMAN.iter().enumerate() {
            let mut n = 0usize;
            for i in (0..*len).rev() {
                let bit = ((code >> i) & 1) as usize;
                if i == 0 {
                    nodes[n][bit] = 0x8000_0000 | sym as u32;
                } else {
                    if nodes[n][bit] == 0 {
                        nodes.push([0, 0]);
                        let idx = (nodes.len() - 1) as u32;
                        nodes[n][bit] = idx;
                    }
                    n = nodes[n][bit] as usize;
                }
            }
        }
        Tree { nodes }
    })
}

/// Decode a Huffman coded string (RFC 7541 5.2): padding must be at most 7 bits of ones, EOS is an error.
pub fn huffman_decode(src: &[u8], max: usize) -> Result<Vec<u8>, Error> {
    let t = tree();
    let mut out = Vec::with_capacity(src.len() * 2);
    let (mut n, mut pad_bits, mut pad_ones) = (0usize, 0u32, true);
    for byte in src {
        for i in (0..8).rev() {
            let bit = ((byte >> i) & 1) as usize;
            let next = t.nodes[n][bit];
            if next == 0 {
                return Err(Error::Huffman);
            }
            if next & 0x8000_0000 != 0 {
                let sym = next & 0x7fff_ffff;
                if sym == 256 {
                    return Err(Error::Huffman);
                }
                if out.len() >= max {
                    return Err(Error::TooLarge);
                }
                out.push(sym as u8);
                n = 0;
                pad_bits = 0;
                pad_ones = true;
            } else {
                n = next as usize;
                pad_bits += 1;
                pad_ones &= bit == 1;
            }
        }
    }
    if pad_bits > 7 || (pad_bits > 0 && !pad_ones) {
        return Err(Error::Huffman);
    }
    Ok(out)
}

// ---- primitives ------------------------------------------------------------------------------------------------

/// integer with an N-bit prefix (RFC 7541 5.1); returns (value, bytes used)
fn int(b: &[u8], prefix: u8) -> Result<(usize, usize), Error> {
    let first = *b.first().ok_or(Error::Truncated)?;
    let mask = (1u16 << prefix) as u8 - 1;
    let mut v = (first & mask) as usize;
    if v < mask as usize {
        return Ok((v, 1));
    }
    let mut shift = 0u32;
    let mut i = 1;
    loop {
        let x = *b.get(i).ok_or(Error::Truncated)?;
        i += 1;
        if shift > 28 {
            return Err(Error::Integer);
        }
        v = v.checked_add(((x & 0x7f) as usize) << shift).ok_or(Error::Integer)?;
        if v > (1 << 30) {
            return Err(Error::Integer);
        }
        if x & 0x80 == 0 {
            return Ok((v, i));
        }
        shift += 7;
    }
}

fn string(b: &[u8]) -> Result<(Vec<u8>, usize), Error> {
    let huff = *b.first().ok_or(Error::Truncated)? & 0x80 != 0;
    let (len, used) = int(b, 7)?;
    if len > MAX_STRING * 2 {
        return Err(Error::TooLarge);
    }
    let raw = b.get(used..used + len).ok_or(Error::Truncated)?;
    let s = if huff {
        huffman_decode(raw, MAX_STRING)?
    } else {
        if len > MAX_STRING {
            return Err(Error::TooLarge);
        }
        raw.to_vec()
    };
    Ok((s, used + len))
}

// ---- decoder ---------------------------------------------------------------------------------------------------

pub struct Decoder {
    table: VecDeque<(Vec<u8>, Vec<u8>)>,
    size: usize,
    /// the size the client may use (own limit from the server's SETTINGS, default 4096)
    allowed: usize,
    cur_max: usize,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

fn entry_size(n: &[u8], v: &[u8]) -> usize {
    n.len() + v.len() + 32
}

impl Decoder {
    pub fn new() -> Self {
        Decoder { table: VecDeque::new(), size: 0, allowed: 4096, cur_max: 4096 }
    }

    /// `SETTINGS_HEADER_TABLE_SIZE` announced by the server (it limits the client's encoder)
    pub fn set_allowed(&mut self, n: usize) {
        self.allowed = n.min(MAX_TABLE);
    }

    fn evict(&mut self, room: usize) {
        while self.size + room > self.cur_max {
            match self.table.pop_back() {
                Some((n, v)) => self.size -= entry_size(&n, &v),
                None => break,
            }
        }
    }

    fn insert(&mut self, n: Vec<u8>, v: Vec<u8>) {
        let es = entry_size(&n, &v);
        self.evict(es);
        if es <= self.cur_max {
            self.size += es;
            self.table.push_front((n, v));
        } else {
            self.table.clear();
            self.size = 0;
        }
    }

    fn get(&self, idx: usize) -> Result<(Vec<u8>, Vec<u8>), Error> {
        if idx == 0 {
            return Err(Error::Index);
        }
        if idx <= 61 {
            let (n, v) = STATIC[idx - 1];
            return Ok((n.as_bytes().to_vec(), v.as_bytes().to_vec()));
        }
        self.table.get(idx - 62).cloned().ok_or(Error::Index)
    }

    /// Decode one complete header block into a field list
    pub fn decode(&mut self, b: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, Error> {
        self.decode_limited(b, usize::MAX)
    }

    /// Like `decode`, but ends with `Error::Budget` as soon as the decoded fields (name + value + 32 each) add up to more
    /// than `limit`: a few bytes of wire can name a 16 KiB table entry again and again, and the work done is the decoded size.
    pub fn decode_limited(&mut self, mut b: &[u8], limit: usize) -> Result<Vec<(Vec<u8>, Vec<u8>)>, Error> {
        let mut out: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut total = 0usize;
        while !b.is_empty() {
            let first = b[0];
            let field = if first & 0x80 != 0 {
                let (idx, used) = int(b, 7)?;
                b = &b[used..];
                Some(self.get(idx)?)
            } else if first & 0x40 != 0 {
                let (idx, used) = int(b, 6)?;
                b = &b[used..];
                let name = if idx == 0 {
                    let (s, u) = string(b)?;
                    b = &b[u..];
                    s
                } else {
                    self.get(idx)?.0
                };
                let (val, u) = string(b)?;
                b = &b[u..];
                self.insert(name.clone(), val.clone());
                Some((name, val))
            } else if first & 0x20 != 0 {
                let (sz, used) = int(b, 5)?;
                b = &b[used..];
                if sz > self.allowed {
                    return Err(Error::TableSize);
                }
                self.cur_max = sz;
                self.evict(0);
                None
            } else {
                // without indexing (0000) and never indexed (0001): 4-bit prefix
                let (idx, used) = int(b, 4)?;
                b = &b[used..];
                let name = if idx == 0 {
                    let (s, u) = string(b)?;
                    b = &b[u..];
                    s
                } else {
                    self.get(idx)?.0
                };
                let (val, u) = string(b)?;
                b = &b[u..];
                Some((name, val))
            };
            if let Some((n, v)) = field {
                total += n.len() + v.len() + 32;
                if total > limit {
                    return Err(Error::Budget);
                }
                if total > MAX_LIST_BYTES || out.len() >= MAX_FIELDS {
                    return Err(Error::TooLarge);
                }
                out.push((n, v));
            }
        }
        Ok(out)
    }

    /// bytes held by the dynamic table: the entry sizes of RFC 7541 (name + value + 32) plus what the two strings and
    /// the list slot cost in memory beyond that
    pub fn held(&self) -> usize {
        self.size + self.table.len() * 64 + 64
    }

    pub fn table_len(&self) -> usize {
        self.table.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    }
    fn names(f: &[(Vec<u8>, Vec<u8>)]) -> Vec<(String, String)> {
        f.iter().map(|(n, v)| (String::from_utf8_lossy(n).into_owned(), String::from_utf8_lossy(v).into_owned())).collect()
    }
    fn p(a: &str, b: &str) -> (String, String) {
        (a.into(), b.into())
    }

    #[test]
    fn rfc_c3_requests_without_huffman() {
        let mut d = Decoder::new();
        let r = names(&d.decode(&hex("8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d")).unwrap());
        assert_eq!(r, vec![p(":method", "GET"), p(":scheme", "http"), p(":path", "/"), p(":authority", "www.example.com")]);
        let r = names(&d.decode(&hex("8286 84be 5808 6e6f 2d63 6163 6865")).unwrap());
        assert_eq!(r, vec![p(":method", "GET"), p(":scheme", "http"), p(":path", "/"), p(":authority", "www.example.com"), p("cache-control", "no-cache")]);
    }

    #[test]
    fn rfc_c4_requests_with_huffman_and_dynamic_table() {
        let mut d = Decoder::new();
        let r = names(&d.decode(&hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff")).unwrap());
        assert_eq!(r[3], p(":authority", "www.example.com"));
        let r = names(&d.decode(&hex("8286 84be 5886 a8eb 1064 9cbf")).unwrap());
        assert_eq!(r[4], p("cache-control", "no-cache"));
        let r = names(&d.decode(&hex("8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf")).unwrap());
        assert_eq!(r, vec![p(":method", "GET"), p(":scheme", "https"), p(":path", "/index.html"), p(":authority", "www.example.com"), p("custom-key", "custom-value")]);
        assert_eq!(d.table_len(), 3);
    }

    #[test]
    fn huffman_edge_cases() {
        // valid: "a" = 00011 + padding 111
        assert_eq!(huffman_decode(&[0b0001_1111], 10).unwrap(), b"a");
        // padding with a zero bit is invalid
        assert_eq!(huffman_decode(&[0b0001_1000], 10), Err(Error::Huffman));
        // more than 7 padding bits are invalid
        assert_eq!(huffman_decode(&[0b0001_1111, 0xff], 10), Err(Error::Huffman));
        // EOS inside the string is invalid
        assert_eq!(huffman_decode(&[0xff, 0xff, 0xff, 0xff], 10), Err(Error::Huffman));
        // limit
        let many = vec![0b0001_1000u8; 100]; // lots of 'a' (5 bits each) - decoding stops at the limit
        assert!(huffman_decode(&many, 20).is_err() || huffman_decode(&many, 20).unwrap().len() <= 20);
    }

    #[test]
    fn integers() {
        assert_eq!(int(&[0b0000_1010], 5).unwrap(), (10, 1));
        assert_eq!(int(&[0b0001_1111, 0b1001_1010, 0b0000_1010], 5).unwrap(), (1337, 3));
        assert_eq!(int(&[0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f], 5), Err(Error::Integer));
        assert_eq!(int(&[0x1f, 0x80], 5), Err(Error::Truncated));
    }

    #[test]
    fn bad_input_is_an_error_not_a_panic() {
        let mut d = Decoder::new();
        assert_eq!(d.decode(&[0x80]), Err(Error::Index)); // index 0
        assert!(d.decode(&[0xff, 0xff, 0xff, 0xff, 0xff, 0x0f]).is_err()); // huge index
        assert!(d.decode(&[0x40, 0x7f]).is_err()); // truncated name length
        assert_eq!(d.decode(&[0x3f, 0xe2, 0x1f]), Err(Error::TableSize)); // size update to 4097 > allowed 4096
        assert!(d.decode(&[0x3f, 0xe1, 0x1f]).is_ok()); // exactly 4096
        // random garbage never panics
        let mut x: u64 = 0x2545F4914F6CDD1D;
        for _ in 0..30_000 {
            let mut b = Vec::new();
            for _ in 0..(x % 40) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                b.push(x as u8);
            }
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let mut d = Decoder::new();
            let _ = d.decode(&b);
        }
    }

    #[test]
    fn table_stays_within_size() {
        let mut d = Decoder::new();
        // many inserts of 1 KiB values: the table never exceeds 4096 bytes
        for i in 0..100u32 {
            let mut blk = vec![0x40, 0x01, b'x'];
            blk.push(0x7f); // value length 127 + continuation: 1000 bytes
            blk.extend_from_slice(&[0xe9, 0x06]); // 127 + 0x69 + 6*128 = 127+105+768 = 1000
            blk.extend(std::iter::repeat(b'a' + (i % 26) as u8).take(1000));
            d.decode(&blk).unwrap();
            assert!(d.size <= 4096, "{}", d.size);
        }
        assert!(d.table_len() <= 4);
    }
}
