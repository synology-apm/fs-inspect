//! How a file is stored when it is not plain extents of one copy (its pieces, laid out by
//! `BtrfsFs::laid_out`), and btrfs's codecs.
//!
//! Each piece of the file is a hole or a preallocated extent (zeros), a plain extent (read
//! where it lies, from either copy of a DUP profile), the inline extent (its data, decoded) or
//! part of a compressed extent: the whole disk extent decodes to `ram_bytes`, and the piece is
//! `num_bytes` from `offset` in that. Every piece of one disk extent shares its unit, so a read
//! reads and decodes it once. A range no item covers (`NO_HOLES`) and the decoded bytes past
//! what an extent produced read as zeros.
//!
//! The codecs: `zlib` (a zlib stream), `zstd` (a frame) and `lzo`, framed by btrfs: the total
//! length (`u32`, little-endian, itself included), then segments of a length (`u32`) and an
//! LZO1X stream of at most one sector; a segment length never straddles a sector, so when less
//! than 4 bytes are left in one, the next length starts in the next sector.

use fs_inspect_core::read::Codec;
use fs_inspect_core::{Error, Result};

/// `BTRFS_COMPRESS_*`.
pub(crate) mod compression {
    pub const ZLIB: u8 = 1;
    pub const LZO: u8 = 2;
    pub const ZSTD: u8 = 3;
}

/// `BTRFS_MAX_UNCOMPRESSED`: the most one compressed extent decodes to.
pub(crate) const MAX_UNCOMPRESSED: u64 = 128 << 10;

/// A compressed extent's codec: `alg` (its LZO segments framed in `sector`s), decoding to `ram`
/// bytes; the rest of the unit zeros.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Compressed {
    pub alg: u8,
    pub ram: u64,
    pub sector: usize,
}

impl Codec for Compressed {
    fn decode(&self, _: u64, stored: &[u8], out: &mut [u8]) -> Result<()> {
        let ram = (self.ram as usize).min(out.len());
        let (head, tail) = out.split_at_mut(ram);
        tail.fill(0);
        decode_into(self.alg, stored, self.ram, head, self.sector)
    }
}

/// `src` compressed with `alg`, decoded to `ram` bytes (the bytes it does not produce are
/// zeros).
pub(crate) fn decode(alg: u8, src: &[u8], ram: u64, sector: usize) -> Result<Vec<u8>> {
    let mut out = vec![0u8; ram.min(MAX_UNCOMPRESSED) as usize];
    decode_into(alg, src, ram, &mut out, sector)?;
    Ok(out)
}

/// `src`, an extent compressed with `alg` that decodes to `ram` bytes, decoded into `out`; the
/// bytes of `out` it does not produce are zeros. Fails when `ram` is over [`MAX_UNCOMPRESSED`].
fn decode_into(alg: u8, src: &[u8], ram: u64, out: &mut [u8], sector: usize) -> Result<()> {
    if ram > MAX_UNCOMPRESSED {
        return Err(Error::corrupt(format!("btrfs compressed extent of {ram} bytes")));
    }
    out.fill(0);
    match alg {
        // Decoded until `ram` bytes are out (a frame may hold more).
        compression::ZLIB => {
            fs_inspect_codec::zlib::decompress_prefix(src, out)?;
        }
        compression::ZSTD => {
            fs_inspect_codec::zstd::decompress_prefix(src, out)?;
        }
        compression::LZO => lzo(src, out, sector)?,
        a => return Err(Error::unsupported(format!("btrfs compression type {a}"))),
    }
    Ok(())
}

/// btrfs's LZO framing (see the module documentation).
fn lzo(src: &[u8], out: &mut [u8], sector: usize) -> Result<()> {
    let bad = |what: &str| Error::corrupt(format!("btrfs lzo: {what}"));
    let le = |o: usize| src.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    let total = le(0).ok_or_else(|| bad("no header"))?;
    if total > src.len() || total < 4 {
        return Err(bad("total length"));
    }
    let (mut o, mut at) = (4usize, 0usize);
    while o < total && at < out.len() {
        if sector - o % sector < 4 {
            o = o.next_multiple_of(sector);
            if o >= total {
                break;
            }
        }
        let n = le(o).ok_or_else(|| bad("segment header"))?;
        o += 4;
        let seg = src.get(o..o + n).filter(|_| o + n <= total).ok_or_else(|| bad("segment past the end"))?;
        if at + sector <= out.len() {
            at += fs_inspect_codec::lzo::decompress(seg, &mut out[at..at + sector])?;
        } else {
            // The last sector: a segment holds a whole one (the kernel compresses an inline
            // extent's sector), of which `out` takes what it has room for.
            let mut whole = vec![0u8; sector];
            let n = fs_inspect_codec::lzo::decompress(seg, &mut whole)?;
            let take = n.min(out.len() - at);
            out[at..at + take].copy_from_slice(&whole[..take]);
            at += take;
        }
        o += n;
    }
    Ok(())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use fs_inspect_core::read::{FileReader, Piece, PieceReader, Store};
    use fs_inspect_io::{DynSource, NO_CONTEXT};

    /// One LZO1X literal run of `b` (at most 238 bytes) and the end marker.
    fn lzo_literal(b: &[u8]) -> Vec<u8> {
        let mut s = vec![17 + b.len() as u8];
        s.extend_from_slice(b);
        s.extend_from_slice(&[0x11, 0, 0]);
        s
    }

    #[test]
    fn lzo_segments_skip_the_sector_tail() {
        let sector = 64;
        let (a, b) = (lzo_literal(&[b'a'; 40]), lzo_literal(b"bb"));
        // Header 4, length 4, segment a (44 bytes): 52, 12 left in the sector; then b.
        let mut s = vec![0u8; 4];
        s.extend_from_slice(&(a.len() as u32).to_le_bytes());
        s.extend_from_slice(&a);
        assert_eq!(s.len(), 52);
        s.extend_from_slice(&(b.len() as u32).to_le_bytes());
        s.extend_from_slice(&b);
        let total = s.len() as u32;
        s[..4].copy_from_slice(&total.to_le_bytes());
        let mut out = vec![0u8; 128];
        lzo(&s, &mut out, sector).unwrap();
        assert_eq!(&out[..40], &[b'a'; 40][..]);
        assert_eq!(&out[40..43], b"bb\0");
        // A total length past the data is refused.
        s[..4].copy_from_slice(&(total + 1).to_le_bytes());
        assert!(lzo(&s, &mut out, sector).is_err());
    }

    #[test]
    fn a_segment_longer_than_the_extent_is_cut() {
        // An inline extent of 10 bytes whose one segment holds 40 (the kernel compresses the
        // sector).
        let a = lzo_literal(&[b'a'; 40]);
        let mut s = ((8 + a.len()) as u32).to_le_bytes().to_vec();
        s.extend_from_slice(&(a.len() as u32).to_le_bytes());
        s.extend_from_slice(&a);
        assert_eq!(decode(compression::LZO, &s, 10, 64).unwrap(), vec![b'a'; 10]);
    }

    /// `b` (at most 65535 bytes) as a zlib stream of one stored block.
    fn zlib_stored(b: &[u8]) -> Vec<u8> {
        let n = b.len() as u16;
        let mut z = vec![0x78, 0x01, 0x01];
        z.extend_from_slice(&n.to_le_bytes());
        z.extend_from_slice(&(!n).to_le_bytes());
        z.extend_from_slice(b);
        let (mut a, mut c) = (1u32, 0u32);
        for &x in b {
            a = (a + u32::from(x)) % 65521;
            c = (c + a) % 65521;
        }
        z.extend_from_slice(&((c << 16) | a).to_be_bytes());
        z
    }

    #[test]
    fn pieces_read_and_map() {
        use fs_inspect_core::read::{Segment, SegmentKind, Unit};
        use std::sync::Arc;
        let bytes: Vec<u8> = (0..=255u8).cycle().take(8192).collect();
        // A zlib extent at 200 decoding to 64 bytes, its two parts sharing the unit.
        let z = zlib_stored(&[7u8; 64]);
        let mut with = bytes.clone();
        with[200..200 + z.len()].copy_from_slice(&z);
        let src_z: DynSource = Arc::new(fs_inspect_io::MemSource::new(with));
        let unit = Arc::new(Unit {
            key: 200,
            len: 64,
            stored: fs_inspect_core::read::Stored::Ranges(vec![fs_inspect_core::ByteRange::new(200, z.len() as u64)]),
            codec: Arc::new(Compressed { alg: compression::ZLIB, ram: 64, sector: 4096 }),
        });
        let held: Arc<[u8]> = Arc::from(&b"0123456789"[..]);
        let r = PieceReader::new(
            Some(src_z),
            9000,
            vec![
                Piece { logical: 0, length: 10, store: Store::Held { bytes: held, at: 0 } },
                Piece { logical: 4096, length: 16, store: Store::Data { physical: 100 } },
                Piece { logical: 4200, length: 8, store: Store::Unit { unit: unit.clone(), at: 0 } },
                Piece { logical: 4300, length: 8, store: Store::Unit { unit, at: 56 } },
            ],
        );
        let r: &dyn FileReader = &r;
        let mut b = vec![9u8; 20];
        assert_eq!(r.read_at(4090, &mut b, NO_CONTEXT).unwrap(), 20);
        assert_eq!(&b[..6], &[0; 6]);
        assert_eq!(&b[6..], &(100..114u8).collect::<Vec<_>>()[..]);
        let mut h = [9u8; 4];
        r.read_at(8, &mut h, NO_CONTEXT).unwrap();
        assert_eq!(&h, b"89\0\0");
        let mut u = vec![0u8; 108];
        r.read_at(4200, &mut u, NO_CONTEXT).unwrap();
        assert_eq!(&u[..8], &[7; 8]);
        assert_eq!(&u[8..100], &[0; 92][..]);
        assert_eq!(&u[100..], &[7; 8]);
        let segs = r.segments(NO_CONTEXT).unwrap();
        assert_eq!(segs[0].kind, SegmentKind::Inline);
        assert_eq!(segs[2].kind, SegmentKind::Data { physical: 100 });
        assert_eq!(segs.last().unwrap(), &Segment { logical: 4308, length: 9000 - 4308, kind: SegmentKind::Hole });
    }
}
