//! Compact list of SHA-256 hashes of known malware (package file `hashes.bin`).
//!
//! The file is built by the rule workshop (`tools/rules`, identical copy of this module – a test in the agent
//! compares both) and delivered inside the signed rule package. The agent never loads it into memory: a lookup is a
//! binary search with `pread` (about 17 reads of 16 bytes), so the list costs no resident memory.
//!
//! Layout (little endian):
//! ```text
//! header (32 bytes): "TYHL", version=1, entry_len=16, 2 reserved, count u32, family_count u32, source_count u32,
//!                    total_len u32, 8 reserved
//! sources:           source_count x 24 bytes (name, NUL padded)
//! entries:           count x 16 bytes, sorted by the first 12 bytes: sha256[0..12], family u16, source u8, kind u8
//! family offsets:    (family_count + 1) x u32, relative to the family blob
//! family blob:       family names (UTF-8, no separators)
//! ```
//! Only the first 12 bytes of each SHA-256 are kept (96 bit: with 200 000 entries the chance that an unrelated file
//! matches is about 1e-24 per file).

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::FileExt;
use std::path::Path;

pub const MAGIC: &[u8; 4] = b"TYHL";
pub const HEADER: usize = 32;
pub const ENTRY: usize = 16;
pub const KEY: usize = 12;
pub const SOURCE_LEN: usize = 24;
/// Upper bounds (a package that exceeds them is rejected)
pub const MAX_ENTRIES: u32 = 4_000_000;
pub const MAX_SOURCES: u32 = 32;
pub const MAX_FAMILIES: u32 = 65_535;
pub const MAX_FAMILY_LEN: usize = 48;

/// File type of the sample (only types that matter on Linux servers)
pub const KINDS: &[(&str, u8)] = &[("elf", 1), ("php", 2), ("shell", 3), ("python", 4), ("perl", 5), ("js", 6)];

pub fn kind_name(k: u8) -> &'static str {
    KINDS.iter().find(|(_, v)| *v == k).map(|(n, _)| *n).unwrap_or("other")
}

pub fn kind_of(name: &str) -> Option<u8> {
    KINDS.iter().find(|(n, _)| *n == name).map(|(_, v)| *v)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Info {
    pub source: String,
    pub family: String,
    pub kind: &'static str,
}

/// Entry for the writer
#[derive(Clone, Debug)]
pub struct Entry {
    pub sha256: [u8; 32],
    pub source: u8,
    pub kind: u8,
    pub family: String,
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// Build the file (workshop and tests). Duplicates (same first 12 bytes) keep the first entry.
pub fn encode(sources: &[String], entries: &[Entry]) -> Result<Vec<u8>, String> {
    if sources.is_empty() || sources.len() as u32 > MAX_SOURCES {
        return Err("1..=32 sources required".into());
    }
    if sources.iter().any(|s| s.is_empty() || s.len() >= SOURCE_LEN) {
        return Err("source name empty or too long".into());
    }
    let mut es: Vec<&Entry> = entries.iter().collect();
    if es.iter().any(|e| e.source as usize >= sources.len()) {
        return Err("unknown source index".into());
    }
    es.sort_by(|a, b| a.sha256[..KEY].cmp(&b.sha256[..KEY]));
    es.dedup_by(|a, b| a.sha256[..KEY] == b.sha256[..KEY]);
    if es.len() as u32 > MAX_ENTRIES {
        return Err("too many entries".into());
    }
    // family 0 is always the empty name (unknown family, also used when the table overflows)
    let mut fams: Vec<String> = vec![String::new()];
    let mut idx = std::collections::HashMap::<String, u16>::new();
    idx.insert(String::new(), 0);
    let mut body = Vec::with_capacity(es.len() * ENTRY);
    for e in &es {
        let f: String = e.family.chars().filter(|c| !c.is_control()).take(MAX_FAMILY_LEN).collect();
        let id = match idx.get(&f) {
            Some(i) => *i,
            None if (fams.len() as u32) < MAX_FAMILIES => {
                fams.push(f.clone());
                idx.insert(f, (fams.len() - 1) as u16);
                (fams.len() - 1) as u16
            }
            None => 0,
        };
        body.extend_from_slice(&e.sha256[..KEY]);
        body.extend_from_slice(&id.to_le_bytes());
        body.push(e.source);
        body.push(e.kind);
    }
    let mut offs = Vec::with_capacity((fams.len() + 1) * 4);
    let mut blob = Vec::new();
    for f in &fams {
        offs.extend_from_slice(&(blob.len() as u32).to_le_bytes());
        blob.extend_from_slice(f.as_bytes());
    }
    offs.extend_from_slice(&(blob.len() as u32).to_le_bytes());
    let total = HEADER + sources.len() * SOURCE_LEN + body.len() + offs.len() + blob.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&[1, ENTRY as u8, 0, 0]);
    out.extend_from_slice(&(es.len() as u32).to_le_bytes());
    out.extend_from_slice(&(fams.len() as u32).to_le_bytes());
    out.extend_from_slice(&(sources.len() as u32).to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&[0u8; 8]);
    for s in sources {
        let mut f = [0u8; SOURCE_LEN];
        f[..s.len()].copy_from_slice(s.as_bytes());
        out.extend_from_slice(&f);
    }
    out.extend_from_slice(&body);
    out.extend_from_slice(&offs);
    out.extend_from_slice(&blob);
    debug_assert_eq!(out.len(), total);
    Ok(out)
}

/// Opened list (file handle plus the small header data; entries are read on demand)
pub struct HashList {
    file: File,
    pub count: u32,
    families: u32,
    sources: Vec<String>,
    entries_at: u64,
    offs_at: u64,
    blob_at: u64,
    blob_len: u32,
}

impl HashList {
    /// Open and validate the structure (sizes, bounds, offsets). Errors for damaged or foreign files.
    pub fn open(path: &Path) -> Result<HashList, String> {
        let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let md = file.metadata().map_err(|e| e.to_string())?;
        if !md.is_file() || md.len() < HEADER as u64 || md.len() > (1 << 28) {
            return Err("not a hash list (size)".into());
        }
        let mut h = [0u8; HEADER];
        file.read_exact_at(&mut h, 0).map_err(|e| e.to_string())?;
        if &h[..4] != MAGIC || h[4] != 1 || h[5] as usize != ENTRY {
            return Err("not a hash list (header)".into());
        }
        let (count, families, nsrc, total) = (u32_at(&h, 8), u32_at(&h, 12), u32_at(&h, 16), u32_at(&h, 20));
        if count > MAX_ENTRIES || families > MAX_FAMILIES || nsrc == 0 || nsrc > MAX_SOURCES || families == 0 {
            return Err("hash list: values out of range".into());
        }
        let entries_at = (HEADER + nsrc as usize * SOURCE_LEN) as u64;
        let offs_at = entries_at + count as u64 * ENTRY as u64;
        let blob_at = offs_at + (families as u64 + 1) * 4;
        if total as u64 != md.len() || blob_at > md.len() {
            return Err("hash list: length does not match the header".into());
        }
        let mut sb = vec![0u8; nsrc as usize * SOURCE_LEN];
        file.read_exact_at(&mut sb, HEADER as u64).map_err(|e| e.to_string())?;
        let sources: Vec<String> = sb
            .chunks(SOURCE_LEN)
            .map(|c| String::from_utf8_lossy(&c[..c.iter().position(|b| *b == 0).unwrap_or(SOURCE_LEN)]).into_owned())
            .collect();
        let mut last = [0u8; 4];
        file.read_exact_at(&mut last, offs_at + families as u64 * 4).map_err(|e| e.to_string())?;
        let blob_len = u32::from_le_bytes(last);
        if blob_at + blob_len as u64 != md.len() {
            return Err("hash list: family table does not match the length".into());
        }
        Ok(HashList { file, count, families, sources, entries_at, offs_at, blob_at, blob_len })
    }

    fn entry(&self, i: u32) -> Option<[u8; ENTRY]> {
        let mut b = [0u8; ENTRY];
        self.file.read_exact_at(&mut b, self.entries_at + i as u64 * ENTRY as u64).ok()?;
        Some(b)
    }

    /// Look up a full SHA-256 digest
    pub fn lookup(&self, sha256: &[u8; 32]) -> Option<Info> {
        let (mut lo, mut hi) = (0u32, self.count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let e = self.entry(mid)?;
            match e[..KEY].cmp(&sha256[..KEY]) {
                std::cmp::Ordering::Equal => return self.info(&e),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    }

    fn info(&self, e: &[u8; ENTRY]) -> Option<Info> {
        let fam = u16::from_le_bytes([e[KEY], e[KEY + 1]]) as u32;
        let source = self.sources.get(e[KEY + 2] as usize)?.clone();
        let mut o = [0u8; 8];
        let family = if fam < self.families && self.file.read_exact_at(&mut o, self.offs_at + fam as u64 * 4).is_ok() {
            let (a, b) = (u32_at(&o, 0), u32_at(&o, 4));
            if a <= b && b <= self.blob_len && b - a <= MAX_FAMILY_LEN as u32 * 4 {
                let mut buf = vec![0u8; (b - a) as usize];
                if self.file.read_exact_at(&mut buf, self.blob_at + a as u64).is_ok() {
                    String::from_utf8_lossy(&buf).into_owned()
                } else {
                    String::new()
                }
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        Some(Info { source, family, kind: kind_name(e[KEY + 3]) })
    }

    pub fn sources(&self) -> &[String] {
        &self.sources
    }
}

/// Convenience: read a whole stream (tests)
pub fn read_all(mut r: impl Read) -> Vec<u8> {
    let mut v = Vec::new();
    let _ = r.read_to_end(&mut v);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(n: u32) -> [u8; 32] {
        let mut d = [0u8; 32];
        // spread over the key space
        for (i, b) in d.iter_mut().enumerate() {
            *b = (n.wrapping_mul(2654435761).rotate_left(i as u32 * 5) >> (i % 8)) as u8 ^ i as u8;
        }
        d
    }

    fn sample(n: u32) -> Vec<u8> {
        let es: Vec<Entry> = (0..n)
            .map(|i| Entry { sha256: digest(i), source: (i % 2) as u8, kind: 1 + (i % 6) as u8, family: if i % 3 == 0 { String::new() } else { format!("Fam{}", i % 50) } })
            .collect();
        encode(&["SrcA".into(), "SrcB".into()], &es).unwrap()
    }

    #[test]
    fn hit_and_miss() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("hashes.bin");
        std::fs::write(&p, sample(5000)).unwrap();
        let l = HashList::open(&p).unwrap();
        assert_eq!(l.count, 5000);
        for i in [0u32, 1, 2, 77, 4999] {
            let r = l.lookup(&digest(i)).unwrap_or_else(|| panic!("entry {i} missing"));
            assert_eq!(r.source, if i % 2 == 0 { "SrcA" } else { "SrcB" });
            assert_eq!(r.family, if i % 3 == 0 { String::new() } else { format!("Fam{}", i % 50) });
            assert_eq!(r.kind, kind_name(1 + (i % 6) as u8));
        }
        for i in 5000..5200 {
            assert!(l.lookup(&digest(i)).is_none(), "{i}");
        }
        // a digest that shares only 11 bytes with an entry does not match
        let mut d11 = digest(3);
        d11[KEY - 1] ^= 1;
        assert!(l.lookup(&d11).is_none());
        // the tail of the digest is irrelevant
        let mut tail = digest(3);
        tail[31] ^= 0xff;
        assert!(l.lookup(&tail).is_some());
    }

    #[test]
    fn size_is_about_16_bytes_per_entry() {
        let b = sample(20_000);
        assert!(b.len() < 20_000 * 17 + 4096, "{}", b.len());
    }

    #[test]
    fn damaged_files_are_rejected() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("h.bin");
        let good = sample(100);
        // truncated
        std::fs::write(&p, &good[..good.len() - 7]).unwrap();
        assert!(HashList::open(&p).is_err());
        // wrong magic
        let mut bad = good.clone();
        bad[0] = b'X';
        std::fs::write(&p, &bad).unwrap();
        assert!(HashList::open(&p).is_err());
        // newer, unknown format version
        let mut v2 = good.clone();
        v2[4] = 2;
        std::fs::write(&p, &v2).unwrap();
        assert!(HashList::open(&p).is_err());
        // garbage counts
        let mut big = good.clone();
        big[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        std::fs::write(&p, &big).unwrap();
        assert!(HashList::open(&p).is_err());
        // empty and tiny files, missing file
        std::fs::write(&p, b"").unwrap();
        assert!(HashList::open(&p).is_err());
        std::fs::write(&p, b"TYHL").unwrap();
        assert!(HashList::open(&p).is_err());
        assert!(HashList::open(&d.path().join("missing")).is_err());
        // a damaged family table never panics a lookup
        let mut fam = good.clone();
        let n = fam.len();
        for b in &mut fam[n - 40..] {
            *b = 0xff;
        }
        std::fs::write(&p, &fam).unwrap();
        if let Ok(l) = HashList::open(&p) {
            for i in 0..100 {
                let _ = l.lookup(&digest(i));
            }
        }
    }

    #[test]
    fn duplicates_and_limits() {
        let e = Entry { sha256: digest(1), source: 0, kind: 1, family: "A".into() };
        let b = encode(&["S".into()], &[e.clone(), e.clone()]).unwrap();
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("h.bin");
        std::fs::write(&p, b).unwrap();
        assert_eq!(HashList::open(&p).unwrap().count, 1);
        assert!(encode(&[], &[]).is_err());
        assert!(encode(&["S".into()], &[Entry { source: 3, ..e.clone() }]).is_err());
        assert!(encode(&["x".repeat(30)], &[]).is_err());
        // empty list is valid and finds nothing
        std::fs::write(&p, encode(&["S".into()], &[]).unwrap()).unwrap();
        let l = HashList::open(&p).unwrap();
        assert!(l.lookup(&digest(1)).is_none());
    }
}
