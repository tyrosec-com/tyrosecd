//! Minimal ELF reader for stage T0: is a program file linked dynamically, which libraries does it name (`DT_NEEDED`),
//! is it a Go program. It READS bytes only (never executes the file) and treats the file as hostile: every offset and
//! size is checked and limited, nothing is allocated from a size taken from the file without a cap.

use std::fs::File;
use std::os::unix::fs::FileExt;

const MAX_PH: usize = 128;
const MAX_DYN: u64 = 64 << 10;
const MAX_STR: u64 = 1 << 20;
const MAX_SH: usize = 512;
const MAX_NEEDED: usize = 256;

/// Random access to the bytes (file or memory)
pub trait At {
    /// fill `buf` from `off`; false if not possible
    fn at(&self, off: u64, buf: &mut [u8]) -> bool;
}

impl At for File {
    fn at(&self, off: u64, buf: &mut [u8]) -> bool {
        self.read_exact_at(buf, off).is_ok()
    }
}

impl At for [u8] {
    fn at(&self, off: u64, buf: &mut [u8]) -> bool {
        let (Ok(o), Some(end)) = (usize::try_from(off), usize::try_from(off).ok().and_then(|o| o.checked_add(buf.len()))) else { return false };
        match self.get(o..end) {
            Some(s) => {
                buf.copy_from_slice(s);
                true
            }
            None => false,
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ElfInfo {
    pub class64: bool,
    pub machine: u16,
    /// program interpreter present = dynamically linked program
    pub has_interp: bool,
    pub has_dynamic: bool,
    /// names from `DT_NEEDED`
    pub needed: Vec<String>,
    /// Go program (section names `.go.buildinfo`, `.gopclntab`, `.note.go.buildid`)
    pub go: bool,
}

struct Rd {
    le: bool,
}

impl Rd {
    fn u16(&self, b: &[u8]) -> u16 {
        let a: [u8; 2] = b[..2].try_into().unwrap();
        if self.le { u16::from_le_bytes(a) } else { u16::from_be_bytes(a) }
    }
    fn u32(&self, b: &[u8]) -> u32 {
        let a: [u8; 4] = b[..4].try_into().unwrap();
        if self.le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) }
    }
    fn u64(&self, b: &[u8]) -> u64 {
        let a: [u8; 8] = b[..8].try_into().unwrap();
        if self.le { u64::from_le_bytes(a) } else { u64::from_be_bytes(a) }
    }
}

fn cstr(buf: &[u8], off: usize) -> Option<String> {
    let s = buf.get(off..)?;
    let end = s.iter().position(|b| *b == 0)?.min(255);
    let t = &s[..end];
    (!t.is_empty() && t.iter().all(|b| (0x20..0x7f).contains(b))).then(|| String::from_utf8_lossy(t).into_owned())
}

/// Read the facts about an ELF file; `None` if it is not an ELF file or is damaged beyond use
pub fn read<A: At + ?Sized>(f: &A) -> Option<ElfInfo> {
    let mut h = [0u8; 64];
    if !f.at(0, &mut h[..52]) {
        return None;
    }
    if &h[..4] != b"\x7fELF" || !(h[4] == 1 || h[4] == 2) || !(h[5] == 1 || h[5] == 2) {
        return None;
    }
    let c64 = h[4] == 2;
    if c64 && !f.at(52, &mut h[52..64]) {
        return None;
    }
    let r = Rd { le: h[5] == 1 };
    let machine = r.u16(&h[18..]);
    let (phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx) = if c64 {
        (r.u64(&h[32..]), r.u64(&h[40..]), r.u16(&h[54..]) as usize, r.u16(&h[56..]) as usize, r.u16(&h[58..]) as usize, r.u16(&h[60..]) as usize, r.u16(&h[62..]) as usize)
    } else {
        (r.u32(&h[28..]) as u64, r.u32(&h[32..]) as u64, r.u16(&h[42..]) as usize, r.u16(&h[44..]) as usize, r.u16(&h[46..]) as usize, r.u16(&h[48..]) as usize, r.u16(&h[50..]) as usize)
    };
    let mut info = ElfInfo { class64: c64, machine, ..Default::default() };

    // --- program headers: PT_INTERP, PT_DYNAMIC, PT_LOAD (virtual address -> file offset)
    let min_ph = if c64 { 56 } else { 32 };
    let mut loads: Vec<(u64, u64, u64)> = Vec::new(); // (vaddr, offset, filesz)
    let mut dynamic: Option<(u64, u64)> = None;
    if phnum > 0 && phentsize >= min_ph && phnum <= MAX_PH {
        for i in 0..phnum {
            let mut p = [0u8; 56];
            let Some(off) = phoff.checked_add((i * phentsize) as u64) else { break };
            if !f.at(off, &mut p[..min_ph]) {
                break;
            }
            let ty = r.u32(&p);
            let (poff, vaddr, filesz) = if c64 { (r.u64(&p[8..]), r.u64(&p[16..]), r.u64(&p[32..])) } else { (r.u32(&p[4..]) as u64, r.u32(&p[8..]) as u64, r.u32(&p[16..]) as u64) };
            match ty {
                1 => {
                    if loads.len() < 64 {
                        loads.push((vaddr, poff, filesz));
                    }
                }
                2 => dynamic = Some((poff, filesz)),
                3 => info.has_interp = true,
                _ => {}
            }
        }
    }

    // --- dynamic section: DT_NEEDED, DT_STRTAB, DT_STRSZ
    if let Some((doff, dsize)) = dynamic {
        info.has_dynamic = true;
        let dsize = dsize.min(MAX_DYN) as usize;
        let mut d = vec![0u8; dsize];
        if f.at(doff, &mut d) {
            let ent = if c64 { 16 } else { 8 };
            let (mut strtab, mut strsz) = (None, 0u64);
            let mut needed_off = Vec::new();
            for e in d.chunks_exact(ent) {
                let (tag, val) = if c64 { (r.u64(e), r.u64(&e[8..])) } else { (r.u32(e) as u64, r.u32(&e[4..]) as u64) };
                match tag {
                    0 => break,
                    1 => {
                        if needed_off.len() < MAX_NEEDED {
                            needed_off.push(val as usize);
                        }
                    }
                    5 => strtab = Some(val),
                    10 => strsz = val,
                    _ => {}
                }
            }
            if let (Some(va), false) = (strtab, needed_off.is_empty()) {
                let fo = loads.iter().find(|(v, _, sz)| va >= *v && va - *v < *sz).and_then(|(v, o, _)| o.checked_add(va - *v));
                if let Some(fo) = fo {
                    let n = strsz.min(MAX_STR) as usize;
                    let mut st = vec![0u8; n];
                    if n > 0 && f.at(fo, &mut st) {
                        info.needed = needed_off.iter().filter_map(|o| cstr(&st, *o)).collect();
                    }
                }
            }
        }
    }

    // --- section names: Go program?
    let min_sh = if c64 { 64 } else { 40 };
    if shoff != 0 && shnum > 0 && shnum <= MAX_SH && shentsize >= min_sh && shstrndx < shnum {
        let sh = |i: usize, b: &mut [u8; 64]| shoff.checked_add((i * shentsize) as u64).is_some_and(|o| f.at(o, &mut b[..min_sh]));
        let mut b = [0u8; 64];
        if sh(shstrndx, &mut b) {
            let (so, ss) = if c64 { (r.u64(&b[24..]), r.u64(&b[32..])) } else { (r.u32(&b[16..]) as u64, r.u32(&b[20..]) as u64) };
            let n = ss.min(MAX_DYN) as usize;
            let mut names = vec![0u8; n];
            if n > 0 && f.at(so, &mut names) {
                for i in 0..shnum {
                    if !sh(i, &mut b) {
                        break;
                    }
                    if let Some(name) = cstr(&names, r.u32(&b) as usize) {
                        if matches!(name.as_str(), ".go.buildinfo" | ".gopclntab" | ".note.go.buildid") {
                            info.go = true;
                            break;
                        }
                    }
                }
            }
        }
    }
    Some(info)
}

#[cfg(any(test, feature = "testelf"))]
pub mod testelf {
    //! Builds small ELF files for tests (64-bit little endian)

    /// `needed`: library names; `interp`: with PT_INTERP; `go`: with a Go section
    pub fn build(needed: &[&str], interp: bool, go: bool) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let mut offs = vec![];
        for n in needed {
            offs.push(strtab.len() as u64);
            strtab.extend_from_slice(n.as_bytes());
            strtab.push(0);
        }
        // layout: [ehdr 64][phdrs 3*56][dynamic][strtab][shstrtab][shdrs]
        let nph = 3u16;
        let ph_off = 64u64;
        let dyn_off = ph_off + nph as u64 * 56;
        let mut dynsec = vec![];
        for o in &offs {
            dynsec.extend_from_slice(&1u64.to_le_bytes());
            dynsec.extend_from_slice(&o.to_le_bytes());
        }
        let str_off = dyn_off + dynsec.len() as u64 + 32;
        dynsec.extend_from_slice(&5u64.to_le_bytes());
        dynsec.extend_from_slice(&(0x400000 + str_off).to_le_bytes()); // vaddr of the strtab
        dynsec.extend_from_slice(&10u64.to_le_bytes());
        dynsec.extend_from_slice(&(strtab.len() as u64).to_le_bytes());
        dynsec.extend_from_slice(&[0u8; 16]); // DT_NULL
        let shstr: &[u8] = if go { b"\0.text\0.go.buildinfo\0" } else { b"\0.text\0.data\0" };
        let shstr_off = str_off + strtab.len() as u64;
        let sh_off = shstr_off + shstr.len() as u64;
        let mut f = vec![0u8; 64];
        f[..4].copy_from_slice(b"\x7fELF");
        f[4] = 2;
        f[5] = 1;
        f[6] = 1;
        f[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        f[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86-64
        f[32..40].copy_from_slice(&ph_off.to_le_bytes());
        f[40..48].copy_from_slice(&sh_off.to_le_bytes());
        f[52..54].copy_from_slice(&64u16.to_le_bytes());
        f[54..56].copy_from_slice(&56u16.to_le_bytes());
        f[56..58].copy_from_slice(&nph.to_le_bytes());
        f[58..60].copy_from_slice(&64u16.to_le_bytes());
        f[60..62].copy_from_slice(&3u16.to_le_bytes()); // null, .text-ish, shstrtab
        f[62..64].copy_from_slice(&2u16.to_le_bytes());
        let ph = |ty: u32, off: u64, vaddr: u64, sz: u64| {
            let mut p = vec![0u8; 56];
            p[..4].copy_from_slice(&ty.to_le_bytes());
            p[8..16].copy_from_slice(&off.to_le_bytes());
            p[16..24].copy_from_slice(&vaddr.to_le_bytes());
            p[32..40].copy_from_slice(&sz.to_le_bytes());
            p
        };
        f.extend(ph(1, 0, 0x400000, 0x10000)); // PT_LOAD covers the whole file
        f.extend(ph(2, dyn_off, 0x400000 + dyn_off, dynsec.len() as u64));
        f.extend(ph(if interp { 3 } else { 0x6474e551 }, 0, 0, 0)); // PT_INTERP or PT_GNU_STACK
        f.extend(&dynsec);
        f.resize(str_off as usize, 0);
        f.extend(&strtab);
        f.extend_from_slice(shstr);
        let name_off = |n: &str| shstr.windows(n.len() + 1).position(|w| &w[..n.len()] == n.as_bytes() && w[n.len()] == 0).unwrap_or(0) as u32;
        let sec = |name: u32, off: u64, size: u64| {
            let mut s = vec![0u8; 64];
            s[..4].copy_from_slice(&name.to_le_bytes());
            s[24..32].copy_from_slice(&off.to_le_bytes());
            s[32..40].copy_from_slice(&size.to_le_bytes());
            s
        };
        f.extend(sec(0, 0, 0));
        f.extend(sec(if go { name_off(".go.buildinfo") } else { name_off(".text") }, 0, 0));
        f.extend(sec(0, shstr_off, shstr.len() as u64));
        f
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use testelf::build;

    #[test]
    fn dynamic_program_with_libs() {
        let e = read(&build(&["libssl.so.3", "libcrypto.so.3", "libc.so.6"], true, false)[..]).unwrap();
        assert!(e.class64 && e.has_interp && e.has_dynamic && !e.go);
        assert_eq!(e.needed, vec!["libssl.so.3", "libcrypto.so.3", "libc.so.6"]);
        assert_eq!(e.machine, 62);
    }

    #[test]
    fn static_program_has_no_interpreter() {
        let e = read(&build(&[], false, true)[..]).unwrap();
        assert!(!e.has_interp && e.needed.is_empty() && e.go);
    }

    #[test]
    fn not_elf_and_short_files() {
        assert!(read(&b"#!/bin/sh\necho hi\n"[..]).is_none());
        assert!(read(&[][..]).is_none());
        assert!(read(&b"\x7fELF"[..]).is_none());
        let mut v = build(&["libssl.so.3"], true, false);
        v[4] = 3; // bad class
        assert!(read(&v[..]).is_none());
    }

    #[test]
    fn works_on_a_real_file_too() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("prog");
        std::fs::write(&p, build(&["libgnutls.so.30"], true, false)).unwrap();
        let e = read(&File::open(&p).unwrap()).unwrap();
        assert_eq!(e.needed, vec!["libgnutls.so.30"]);
    }

    /// poor man's fuzz test: thousands of damaged variants must never panic, hang or allocate wildly
    #[test]
    fn damaged_files_never_panic() {
        let base = build(&["libssl.so.1.1", "libcrypto.so.1.1"], true, true);
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..20000 {
            let mut v = base.clone();
            for _ in 0..(1 + next() % 8) {
                let i = (next() % v.len() as u64) as usize;
                v[i] = match next() % 3 {
                    0 => 0xff,
                    1 => 0,
                    _ => next() as u8,
                };
            }
            if round % 7 == 0 {
                v.truncate((next() % v.len() as u64) as usize);
            }
            let _ = read(&v[..]);
        }
    }

    #[test]
    fn huge_sizes_in_the_file_are_capped() {
        let mut v = build(&["libssl.so.3"], true, false);
        // phnum huge, dynamic size huge
        v[56..58].copy_from_slice(&60000u16.to_le_bytes());
        assert!(read(&v[..]).is_some());
        let mut v = build(&["libssl.so.3"], true, false);
        let dyn_ph = 64 + 56 + 32; // filesz of the second program header
        v[dyn_ph..dyn_ph + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        let _ = read(&v[..]);
    }
}
