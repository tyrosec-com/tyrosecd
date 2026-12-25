//! Reader for LZ4 frames (`*.lz4`): apt keeps the package indexes of Ubuntu as `*_Packages.lz4`. Pure Rust, no dependency, no
//! `unsafe`, no external program. Decodes block by block in bounded memory (history 64 KiB + one block of at most 4 MiB), so a
//! damaged or hostile file ends with an error (`InvalidData`), never with a crash or an unbounded allocation.
//!
//! Supported: frame format (magic `04 22 4D 18`), independent and linked blocks, uncompressed blocks, block and content
//! checksums (skipped, not verified), content size, several frames in a row, skippable frames. Not supported: dictionaries
//! and the legacy format (an error). The checksums are not verified: the inventory only reads, and a damaged index would
//! show up as a parse error or a wrong version, which the version comparison treats like any other text.

use std::io::{self, Read};

const MAGIC: u32 = 0x184D_2204;
const SKIP_MIN: u32 = 0x184D_2A50;
const SKIP_MAX: u32 = 0x184D_2A5F;
const HISTORY: usize = 64 << 10;
/// Upper limit of the decoded size of one file: an index of a real system is a few dozen MB
const MAX_OUT: u64 = 1 << 30;

pub struct Lz4Reader<R: Read> {
    src: R,
    /// history (at most `HISTORY` bytes) followed by the current block; `pos..` is not yet handed out
    buf: Vec<u8>,
    pos: usize,
    max_block: usize,
    block_sum: bool,
    content_sum: bool,
    in_frame: bool,
    done: bool,
    total: u64,
    scratch: Vec<u8>,
}

fn bad(m: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m)
}

impl<R: Read> Lz4Reader<R> {
    pub fn new(src: R) -> Self {
        Lz4Reader { src, buf: Vec::new(), pos: 0, max_block: 0, block_sum: false, content_sum: false, in_frame: false, done: false, total: 0, scratch: Vec::new() }
    }

    fn u32(&mut self) -> io::Result<Option<u32>> {
        let mut b = [0u8; 4];
        let mut got = 0;
        while got < 4 {
            match self.src.read(&mut b[got..])? {
                0 if got == 0 => return Ok(None),
                0 => return Err(bad("lz4: truncated")),
                n => got += n,
            }
        }
        Ok(Some(u32::from_le_bytes(b)))
    }

    fn skip(&mut self, n: u64) -> io::Result<()> {
        let copied = io::copy(&mut (&mut self.src).take(n), &mut io::sink())?;
        if copied != n {
            return Err(bad("lz4: truncated"));
        }
        Ok(())
    }

    /// next frame header; `false` = end of the file
    fn frame_header(&mut self) -> io::Result<bool> {
        loop {
            let Some(m) = self.u32()? else { return Ok(false) };
            if (SKIP_MIN..=SKIP_MAX).contains(&m) {
                let n = self.u32()?.ok_or_else(|| bad("lz4: truncated"))?;
                self.skip(u64::from(n))?;
                continue;
            }
            if m != MAGIC {
                return Err(bad("lz4: not a frame"));
            }
            break;
        }
        let mut d = [0u8; 2];
        self.src.read_exact(&mut d)?;
        let (flg, bd) = (d[0], d[1]);
        if flg >> 6 != 1 || flg & 0x02 != 0 || bd & 0x8F != 0 {
            return Err(bad("lz4: unsupported frame"));
        }
        if flg & 0x01 != 0 {
            return Err(bad("lz4: dictionary not supported"));
        }
        self.block_sum = flg & 0x10 != 0;
        self.content_sum = flg & 0x04 != 0;
        self.max_block = match (bd >> 4) & 7 {
            4 => 64 << 10,
            5 => 256 << 10,
            6 => 1 << 20,
            7 => 4 << 20,
            _ => return Err(bad("lz4: block size")),
        };
        // content size (8 bytes) if announced, then the header checksum (1 byte)
        self.skip(if flg & 0x08 != 0 { 9 } else { 1 })?;
        self.in_frame = true;
        Ok(true)
    }

    /// decode the next block into `buf`; `false` = the frame ended
    fn block(&mut self) -> io::Result<bool> {
        let hdr = self.u32()?.ok_or_else(|| bad("lz4: truncated"))?;
        if hdr == 0 {
            if self.content_sum {
                self.skip(4)?;
            }
            self.in_frame = false;
            return Ok(false);
        }
        let stored = hdr & 0x8000_0000 != 0;
        let len = (hdr & 0x7FFF_FFFF) as usize;
        if len > self.max_block {
            return Err(bad("lz4: block too large"));
        }
        let mut data = std::mem::take(&mut self.scratch);
        data.clear();
        data.resize(len, 0);
        self.src.read_exact(&mut data)?;
        if self.block_sum {
            self.skip(4)?;
        }
        // keep only the history of the last block
        if self.pos > 0 || self.buf.len() > HISTORY {
            let keep = self.buf.len().min(HISTORY);
            self.buf.drain(..self.buf.len() - keep);
            self.pos = self.buf.len();
        }
        let start = self.buf.len();
        let r = if stored {
            self.buf.extend_from_slice(&data);
            Ok(())
        } else {
            decode_block(&data, &mut self.buf, start, self.max_block)
        };
        self.scratch = data;
        r?;
        self.total += (self.buf.len() - start) as u64;
        if self.total > MAX_OUT {
            return Err(bad("lz4: decoded size over the limit"));
        }
        self.pos = start;
        Ok(true)
    }
}

/// One compressed block (sequences of literals and matches). `start`: where the block begins in `out` (before it: history)
fn decode_block(inp: &[u8], out: &mut Vec<u8>, start: usize, max_block: usize) -> io::Result<()> {
    let mut i = 0usize;
    let ext = |i: &mut usize, mut n: usize| -> io::Result<usize> {
        loop {
            let b = *inp.get(*i).ok_or_else(|| bad("lz4: truncated block"))?;
            *i += 1;
            n += b as usize;
            if n > max_block {
                return Err(bad("lz4: length over the block size"));
            }
            if b != 255 {
                return Ok(n);
            }
        }
    };
    while i < inp.len() {
        let token = inp[i];
        i += 1;
        let mut lit = (token >> 4) as usize;
        if lit == 15 {
            lit = ext(&mut i, lit)?;
        }
        let end = i.checked_add(lit).filter(|e| *e <= inp.len()).ok_or_else(|| bad("lz4: literals past the block"))?;
        out.extend_from_slice(&inp[i..end]);
        i = end;
        if out.len() - start > max_block {
            return Err(bad("lz4: block too large"));
        }
        if i == inp.len() {
            return Ok(()); // the last sequence has no match
        }
        if i + 2 > inp.len() {
            return Err(bad("lz4: truncated block"));
        }
        let off = u16::from_le_bytes([inp[i], inp[i + 1]]) as usize;
        i += 2;
        if off == 0 || off > out.len() {
            return Err(bad("lz4: offset outside the history"));
        }
        let mut m = (token & 15) as usize;
        if m == 15 {
            m = ext(&mut i, m)?;
        }
        m += 4;
        if out.len() - start + m > max_block {
            return Err(bad("lz4: block too large"));
        }
        let from = out.len() - off;
        if off >= m {
            out.extend_from_within(from..from + m);
        } else {
            // overlapping copy: the pattern repeats
            for k in 0..m {
                let b = out[from + k];
                out.push(b);
            }
        }
    }
    Ok(())
}

impl<R: Read> Read for Lz4Reader<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        loop {
            if self.pos < self.buf.len() {
                let n = dst.len().min(self.buf.len() - self.pos);
                dst[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if self.done {
                return Ok(0);
            }
            if !self.in_frame {
                if !self.frame_header()? {
                    self.done = true;
                    return Ok(0);
                }
                // frames are independent of each other: no history across them
                self.buf.clear();
                self.pos = 0;
            }
            self.block()?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(blocks: &[(bool, &[u8])], flg_extra: u8) -> Vec<u8> {
        // FLG: version 01, linked blocks (no independence bit), optional bits from `flg_extra`; BD: 64 KiB
        let mut v = MAGIC.to_le_bytes().to_vec();
        v.extend([0x40 | flg_extra, 0x40, 0x00]);
        for (stored, d) in blocks {
            let h = d.len() as u32 | if *stored { 0x8000_0000 } else { 0 };
            v.extend(h.to_le_bytes());
            v.extend_from_slice(d);
            if flg_extra & 0x10 != 0 {
                v.extend([0; 4]);
            }
        }
        v.extend([0; 4]);
        if flg_extra & 0x04 != 0 {
            v.extend([0; 4]);
        }
        v
    }
    fn read_all(b: &[u8]) -> io::Result<Vec<u8>> {
        let mut o = Vec::new();
        Lz4Reader::new(b).read_to_end(&mut o)?;
        Ok(o)
    }

    #[test]
    fn stored_and_compressed_blocks_with_overlap_and_history() {
        // "abcabcabcabc" + "xyz": literals "abc", match offset 3 len 9 (token 0x35, extra none: 9-4=5), then literal-only "xyz"
        let b1: Vec<u8> = vec![0x35, b'a', b'b', b'c', 3, 0, 0x30, b'x', b'y', b'z'];
        assert_eq!(read_all(&frame(&[(false, &b1)], 0)).unwrap(), b"abcabcabcabcxyz");
        // second block refers to the history of the first (linked blocks): literal "Q", match offset 5 len 4 -> bytes of block 1
        let b2: Vec<u8> = vec![0x10, b'Q', 5, 0];
        assert_eq!(read_all(&frame(&[(true, b"0123"), (false, &b2)], 0)).unwrap(), b"0123Q0123");
        // block checksum + content checksum + content size flags are skipped; two frames in a row and a skippable frame between
        let mut two = frame(&[(true, b"one ")], 0x14);
        two.extend(SKIP_MIN.to_le_bytes());
        two.extend(3u32.to_le_bytes());
        two.extend([1, 2, 3]);
        two.extend(frame(&[(true, b"two")], 0));
        assert_eq!(read_all(&two).unwrap(), b"one two");
        assert_eq!(read_all(&[]).unwrap(), b"");
    }

    #[test]
    fn long_lengths_with_extension_bytes() {
        // literal run of 300 bytes (15 + 255 + 30) and a match of 600 (15 + 255 + 255 + 71 + 4)
        let mut b = vec![0xFF, 255, 30];
        b.extend((0..300u32).map(|x| (x % 251) as u8));
        b.extend([1, 0]); // offset 1: overlap, repeats the last byte
        b.extend([255, 71]);
        let out = read_all(&frame(&[(false, &b)], 0)).unwrap();
        assert_eq!(out.len(), 300 + 15 + 255 + 71 + 4);
        assert!(out[300..].iter().all(|x| *x == out[299]));
    }

    #[test]
    fn damaged_input_is_an_error_not_a_crash() {
        for bad in [
            &b"\x04\x22\x4d"[..],                                  // truncated magic
            &b"hello world, not a frame"[..],                      // not a frame
            &[0x04, 0x22, 0x4D, 0x18, 0x40, 0x40, 0x00, 5, 0, 0, 0, 1][..], // block cut off
            &[0x04, 0x22, 0x4D, 0x18, 0x41, 0x40, 0x00][..],       // dictionary
        ] {
            assert!(read_all(bad).is_err(), "{bad:?}");
        }
        // offset outside the history, offset 0, literals past the end, length past the block size
        for blk in [vec![0x01, b'a', 9, 0], vec![0x01, b'a', 0, 0], vec![0xF0, 200], vec![0x0F, 1, 0, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 1]] {
            assert!(read_all(&frame(&[(false, &blk)], 0)).is_err(), "{blk:?}");
        }
        // a stored block larger than the frame allows
        let mut big = frame(&[], 0);
        big.truncate(big.len() - 4);
        big.extend(((64u32 << 10) + 1).to_le_bytes());
        assert!(read_all(&big).is_err());
    }
}

#[cfg(test)]
mod real_files {
    use super::*;

    /// written by apt itself (Ubuntu 24.04, noble-backports multiverse): linked blocks, no checksums, no content size
    #[test]
    fn apt_written_index() {
        let b = include_bytes!("../testdata/apt-written-backports-multiverse.lz4");
        let o = Lz4Reader::new(&b[..]).bytes().collect::<Result<Vec<u8>, _>>().unwrap();
        assert_eq!(o.len(), 1062);
        let t = String::from_utf8(o).unwrap();
        assert!(t.starts_with("Package: linux-entra-sso\n") && t.contains("Version: 1.8.0-1~bpo24.04.2\n") && t.ends_with("\n\n"), "{t}");
    }

    /// made by the `lz4` program (v1.9.4, `-9 -B4 -BD`, with content checksum) from 10 packages of noble-security/main
    #[test]
    fn lz4_program_frame() {
        let b = include_bytes!("../testdata/ubuntu-security-main-excerpt.lz4");
        let mut o = Vec::new();
        // handed out in tiny pieces: the reader must not depend on the size of the caller's buffer
        let mut r = Lz4Reader::new(&b[..]);
        let mut piece = [0u8; 7];
        loop {
            let n = r.read(&mut piece).unwrap();
            if n == 0 {
                break;
            }
            o.extend_from_slice(&piece[..n]);
        }
        assert_eq!(o.len(), 11971);
        let t = String::from_utf8(o).unwrap();
        assert!(t.starts_with("Package: accountsservice\n") && t.contains("\nPackage: aide-common\n") && t.ends_with("/+filebug\n\n"));
        assert_eq!(t.matches("\nPackage: ").count() + 1, 10);
    }
}
