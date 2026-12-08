//! The one way a stream's bytes are read ([`read`]): every read planned from its stream's
//! [`Layout`], the volume bytes of all of them handed to each source as one batch, each
//! [`Fetch`](super::Fetch) asked once, each unit decoded once, then copied out.
//!
//! Volume bytes a call holds itself (units' stored bytes, small pieces of the reads) are laid
//! out as the runs that read them: one buffer per call, each run's bytes in it as they are on
//! the volume, gaps included, so a run is read in place and nothing is copied between buffers
//! but small pieces out to their reads.

use super::{Job, Layout, PIECE, Store, Stored, Unit, UnitMemo, absent};
use crate::error::{Error, Result};
use fs_inspect_io::ahead::{HelperReads, unordered};
use fs_inspect_io::batch::{BATCH_BYTES, GAP_BYTES};
use fs_inspect_io::{DynSource, ReadContext, RunBuf};
use std::collections::HashMap;
use std::ops::Range;
use std::sync::Arc;

/// Pieces of a read shorter than this are read with the call's other held bytes (merged with
/// bytes close to them) and copied out; longer ones are read straight into their place.
const STAGED: u64 = GAP_BYTES;

/// Volume bytes read straight into `buf`: a run of `parts` (ranges of `buf`; the rest is
/// what the run reads through).
struct Item<'b> {
    source: DynSource,
    at: u64,
    buf: &'b mut [u8],
    parts: Vec<Range<usize>>,
    /// Other places holding the same bytes, tried in order when `at` does not read.
    alts: Vec<u64>,
}

impl<'b> Item<'b> {
    /// All of `buf`, from `at`.
    fn whole(source: DynSource, at: u64, buf: &'b mut [u8], alts: Vec<u64>) -> Item<'b> {
        let parts = std::iter::once(0..buf.len()).collect();
        Item { source, at, buf, parts, alts }
    }
}

/// A unit decoded: its stored bytes, where it goes.
struct Decode<'a> {
    unit: &'a Unit,
    stored: &'a [u8],
    out: &'a mut [u8],
}

/// Volume bytes the call holds: where they go once read.
struct Staged<'b> {
    source: DynSource,
    at: u64,
    len: usize,
    to: To<'b>,
}

enum To<'b> {
    /// A piece of a read, copied out.
    Piece(&'b mut [u8]),
    /// The stored bytes of unit `.0` (stored in one range).
    Unit(usize),
    /// Bytes `.1..` of the stored bytes of unit `.0` (stored in several ranges).
    Part(usize, usize),
}

/// A unit the reads need, and where it is decoded.
struct Want<'b> {
    unit: Arc<Unit>,
    source: Option<DynSource>,
    memo: Option<&'b UnitMemo>,
    out: Out<'b>,
}

enum Out<'b> {
    /// Straight into the one read that covers it whole.
    Into(&'b mut [u8]),
    /// Into a buffer of its own, copied out to each piece that uses it.
    Scratch(Vec<u8>),
    /// Decoded already (its memo).
    Done(Arc<Vec<u8>>),
}

/// A piece of a read that a unit fills: bytes `from..` of unit `want`.
struct Use<'b> {
    want: usize,
    from: usize,
    buf: &'b mut [u8],
}

/// A unit's stored bytes.
enum Raw {
    Missing,
    /// These bytes of the call's buffer of held volume bytes.
    Read(Range<usize>),
    /// Gathered from several places of it.
    Own(Vec<u8>),
    Held(Arc<[u8]>),
    Fetched(Arc<Vec<u8>>),
}

impl Raw {
    fn bytes<'a>(&'a self, read: &'a [u8]) -> &'a [u8] {
        match self {
            Raw::Missing => &[],
            Raw::Read(r) => &read[r.clone()],
            Raw::Own(v) => v,
            Raw::Held(b) => b,
            Raw::Fetched(v) => v,
        }
    }
}

/// [`read_files`](super::read_files).
pub(super) fn read(jobs: &mut [Job<'_, '_>], depth: usize, ctx: &ReadContext) -> Result<()> {
    let mut held: Vec<u8> = Vec::new();
    let mut items: Vec<Item<'_>> = Vec::new();
    let mut staged: Vec<Staged<'_>> = Vec::new();
    let mut wants: Vec<Want<'_>> = Vec::new();
    let mut uses: Vec<Use<'_>> = Vec::new();
    let mut found: HashMap<(usize, u64), usize> = HashMap::new();

    // Plan: zeros and held bytes now; volume bytes and units for later.
    for (j, Job { of, reads, memo }) in jobs.iter_mut().enumerate() {
        let memo = *memo;
        for (offset, buf) in reads.iter_mut() {
            if buf.is_empty() {
                continue;
            }
            let (offset, end) = (*offset, *offset + buf.len() as u64);
            let layout = of.layout(offset..end, ctx)?;
            let Layout { source, pieces } = &*layout;
            let need_source = || source.clone().ok_or_else(|| Error::corrupt("a stream's data without a volume"));
            let (mut at, mut rest) = (offset, &mut **buf);
            for p in pieces {
                if at >= end {
                    break;
                }
                if p.end() <= at {
                    continue;
                }
                if p.logical > at {
                    return Err(Error::corrupt(format!("a stream's layout leaves out offset {at}")));
                }
                let hi = p.end().min(end);
                let (dst, tail) = std::mem::take(&mut rest).split_at_mut((hi - at) as usize);
                rest = tail;
                let d = at - p.logical;
                match &p.store {
                    Store::Hole | Store::Zero { .. } => dst.fill(0),
                    Store::Absent => return Err(absent(at)),
                    Store::Held { bytes, at: from } => {
                        let s = from + d as usize;
                        let src = (bytes.get(s..s + dst.len()))
                            .ok_or_else(|| Error::corrupt(format!("held bytes of a stream end before offset {hi}")))?;
                        dst.copy_from_slice(src);
                    }
                    Store::Data { physical } if (dst.len() as u64) < STAGED => {
                        let (source, len) = (need_source()?, dst.len());
                        staged.push(Staged { source, at: physical + d, len, to: To::Piece(dst) });
                    }
                    Store::Data { physical } => {
                        items.push(Item::whole(need_source()?, physical + d, dst, Vec::new()));
                    }
                    Store::Copies { physical } => {
                        let (first, others) =
                            physical.split_first().ok_or_else(|| Error::corrupt("a range stored in no copy"))?;
                        let alts = others.iter().map(|o| o + d).collect();
                        items.push(Item::whole(need_source()?, first + d, dst, alts));
                    }
                    Store::Unit { unit, at: from } => {
                        let want = *found.entry((j, unit.key)).or_insert_with(|| {
                            let out = Out::Scratch(Vec::new());
                            wants.push(Want { unit: unit.clone(), source: source.clone(), memo, out });
                            wants.len() - 1
                        });
                        uses.push(Use { want, from: (from + d) as usize, buf: dst });
                    }
                }
                at = hi;
            }
            if at < end {
                return Err(Error::corrupt(format!("a stream's layout ends at offset {at}, inside a read")));
            }
        }
    }

    // A unit one read covers whole decodes straight into it; one decoded already comes from
    // its memo; the rest decode into buffers of their own.
    let mut count = vec![0usize; wants.len()];
    for u in &uses {
        count[u.want] += 1;
    }
    let mut copies = Vec::new();
    for u in uses {
        let w = &mut wants[u.want];
        if count[u.want] == 1 && u.from == 0 && u.buf.len() == w.unit.len {
            w.out = Out::Into(u.buf);
        } else {
            copies.push(u);
        }
    }
    for w in &mut wants {
        if matches!(w.out, Out::Scratch(_)) {
            w.out = match w.memo.and_then(|m| m.get(w.unit.key)) {
                Some(d) => Out::Done(d),
                None => Out::Scratch(vec![0u8; w.unit.len]),
            };
        }
    }

    // Read: the units' stored bytes and the small pieces held, the rest of the data straight
    // into place, then what each fetch gives.
    let mut raws: Vec<Raw> = Vec::with_capacity(wants.len());
    for (i, w) in wants.iter().enumerate() {
        raws.push(match (&w.out, &w.unit.stored) {
            (Out::Done(_), _) | (_, Stored::Fetched { .. }) => Raw::Missing,
            (_, Stored::Held(b)) => Raw::Held(b.clone()),
            (_, Stored::Ranges(ranges)) => {
                let source = w.source.clone().ok_or_else(|| Error::corrupt("a stream's unit without a volume"))?;
                let mut joined: Vec<Range<u64>> = Vec::with_capacity(ranges.len());
                for r in ranges.iter().filter(|r| r.length > 0) {
                    match joined.last_mut() {
                        Some(last) if last.end == r.offset => last.end += r.length,
                        _ => joined.push(r.offset..r.offset + r.length),
                    }
                }
                if let [r] = joined.as_slice() {
                    staged.push(Staged { source, at: r.start, len: (r.end - r.start) as usize, to: To::Unit(i) });
                    Raw::Missing
                } else {
                    let mut from = 0usize;
                    for r in &joined {
                        let len = (r.end - r.start) as usize;
                        staged.push(Staged { source: source.clone(), at: r.start, len, to: To::Part(i, from) });
                        from += len;
                    }
                    Raw::Own(vec![0u8; from])
                }
            }
        });
    }
    let (runs, places) = lay_out(&staged);
    held.resize(runs.iter().map(|r| r.len).sum(), 0);
    let mut rest = &mut held[..];
    for r in runs {
        let (buf, tail) = std::mem::take(&mut rest).split_at_mut(r.len);
        rest = tail;
        items.push(Item { source: r.source, at: r.at, buf, parts: r.parts, alts: Vec::new() });
    }
    read_items(items, ctx)?;
    for (s, place) in staged.into_iter().zip(places) {
        let bytes = &held[place..place + s.len];
        match s.to {
            To::Piece(dst) => dst.copy_from_slice(bytes),
            To::Unit(i) => raws[i] = Raw::Read(place..place + s.len),
            To::Part(i, from) => {
                if let Raw::Own(v) = &mut raws[i] {
                    v[from..from + s.len].copy_from_slice(bytes);
                }
            }
        }
    }
    fetch(&wants, &mut raws, ctx)?;

    // Decode: jobs of about a piece's decoded bytes each, `depth` at once (as many helpers
    // as the bytes call for, not one per small unit).
    let mut jobs: Vec<Vec<Decode<'_>>> = Vec::new();
    let mut bytes = 0usize;
    for (Want { unit, out, .. }, raw) in wants.iter_mut().zip(&raws) {
        let out: &mut [u8] = match out {
            Out::Into(b) => b,
            Out::Scratch(v) => v,
            Out::Done(_) => continue,
        };
        let work = Decode { unit, stored: raw.bytes(&held), out };
        match jobs.last_mut() {
            Some(job) if bytes < PIECE as usize => job.push(work),
            _ => {
                jobs.push(vec![work]);
                bytes = 0;
            }
        }
        bytes += unit.len;
    }
    let decode = |job: Vec<Decode<'_>>| {
        job.into_iter().try_for_each(|Decode { unit, stored, out }| unit.codec.decode(unit.key, stored, out))
    };
    unordered::<_, _, Error>(depth.max(1), HelperReads::Serial, jobs, &decode, &mut |r| r)?;

    // Copy out, and keep what was read only in part.
    for u in copies {
        let w = &wants[u.want];
        let decoded: &[u8] = match &w.out {
            Out::Scratch(v) => v,
            Out::Done(d) => d,
            Out::Into(_) => &[],
        };
        let src = (decoded.get(u.from..u.from + u.buf.len()))
            .ok_or_else(|| Error::corrupt(format!("a unit of {} bytes read from byte {}", decoded.len(), u.from)))?;
        u.buf.copy_from_slice(src);
    }
    for w in wants {
        if let (Out::Scratch(v), Some(memo)) = (w.out, w.memo) {
            memo.insert(w.unit.key, Arc::new(v));
        }
    }
    Ok(())
}

/// A run of held volume bytes: `len` bytes from `at`, of which `parts` are wanted.
struct HeldRun {
    source: DynSource,
    at: u64,
    len: usize,
    parts: Vec<Range<usize>>,
}

/// The runs that read `staged` (bytes close together on one source merged, at most
/// [`BATCH_BYTES`] a run, bytes wanted twice read once), one after another in one buffer, and
/// where in it each of `staged` is.
fn lay_out(staged: &[Staged<'_>]) -> (Vec<HeldRun>, Vec<usize>) {
    let mut order: Vec<usize> = (0..staged.len()).collect();
    order.sort_by_key(|&i| (addr(&staged[i].source), staged[i].at));
    let mut runs: Vec<HeldRun> = Vec::new();
    let mut places = vec![0usize; staged.len()];
    let mut base = 0usize;
    for i in order {
        let s = &staged[i];
        let end = s.at + s.len as u64;
        let joins = runs.last().is_some_and(|r| {
            let r_end = r.at + r.len as u64;
            addr(&r.source) == addr(&s.source) && s.at <= r_end + GAP_BYTES && end.max(r_end) - r.at <= BATCH_BYTES
        });
        if !joins {
            base += runs.last().map_or(0, |r| r.len);
            runs.push(HeldRun { source: s.source.clone(), at: s.at, len: 0, parts: Vec::new() });
        }
        let Some(r) = runs.last_mut() else { continue };
        let from = (s.at - r.at) as usize;
        let to = from + s.len;
        r.len = r.len.max(to);
        match r.parts.last_mut() {
            Some(last) if from <= last.end => last.end = last.end.max(to),
            _ => r.parts.push(from..to),
        }
        places[i] = base + from;
    }
    (runs, places)
}

/// The address of `s`, which tells sources apart.
fn addr(s: &DynSource) -> usize {
    Arc::as_ptr(s).cast::<()>() as usize
}

/// Read `items`: each source's as one [`read_batch`](fs_inspect_io::BlockSource::read_batch)
/// (as many as it takes to keep its runs apart, when two places share bytes). When a batch
/// fails, its items are read again alone, each trying its other copies.
fn read_items(mut items: Vec<Item<'_>>, ctx: &ReadContext) -> Result<()> {
    items.sort_by_key(|i| (addr(&i.source), i.at));
    while let Some(first) = items.first() {
        let key = addr(&first.source);
        let rest = items.split_off(items.partition_point(|i| addr(&i.source) == key));
        read_source(items, ctx)?;
        items = rest;
    }
    Ok(())
}

/// [`read_items`] of one source's items, sorted by offset: in passes of items apart from
/// each other, each pass one batch.
fn read_source(mut pending: Vec<Item<'_>>, ctx: &ReadContext) -> Result<()> {
    let Some(source) = pending.first().map(|i| i.source.clone()) else { return Ok(()) };
    while !pending.is_empty() {
        // The items apart from the one before them read now, the others in the next pass.
        let mut end = 0u64;
        let (mut now, later): (Vec<_>, Vec<_>) = pending.into_iter().partition(|i| {
            let apart = i.at >= end;
            if apart {
                end = i.at + i.buf.len() as u64;
            }
            apart
        });
        let whole = {
            let mut batch: Vec<RunBuf<'_>> =
                now.iter_mut().map(|i| RunBuf { offset: i.at, buf: &mut *i.buf, parts: &i.parts }).collect();
            source.read_batch(&mut batch, ctx)
        };
        match whole {
            Ok(()) => {}
            Err(e) if e.is_cancelled() => return Err(e.into()),
            Err(_) => {
                for i in &mut now {
                    alone(&source, i, ctx)?;
                }
            }
        }
        pending = later;
    }
    Ok(())
}

/// Read `item`'s parts by themselves, from its other copies when its place does not read.
fn alone(source: &DynSource, item: &mut Item<'_>, ctx: &ReadContext) -> Result<()> {
    for p in &item.parts {
        let buf = &mut item.buf[p.clone()];
        let at = item.at + p.start as u64;
        let first = match source.read_exact_at(at, buf, ctx) {
            Ok(()) => continue,
            Err(e) => e,
        };
        if !first.is_cancelled()
            && item.alts.iter().any(|&a| source.read_exact_at(a + p.start as u64, buf, ctx).is_ok())
        {
            continue;
        }
        return Err(first.into());
    }
    Ok(())
}

/// The stored bytes of every fetched unit not decoded already: one call to each fetcher with
/// all its keys.
fn fetch(wants: &[Want<'_>], raws: &mut [Raw], ctx: &ReadContext) -> Result<()> {
    /// One fetcher's units: their places in `wants`, their keys.
    struct Group<'w> {
        by: &'w Arc<dyn super::Fetch>,
        at: Vec<usize>,
        keys: Vec<u64>,
    }
    let mut groups: Vec<Group<'_>> = Vec::new();
    for (i, w) in wants.iter().enumerate() {
        if let (Out::Into(_) | Out::Scratch(_), Stored::Fetched { by, key, .. }) = (&w.out, &w.unit.stored) {
            match groups.iter_mut().find(|g| std::ptr::addr_eq(Arc::as_ptr(g.by), Arc::as_ptr(by))) {
                Some(g) => {
                    g.at.push(i);
                    g.keys.push(*key);
                }
                None => groups.push(Group { by, at: vec![i], keys: vec![*key] }),
            }
        }
    }
    for Group { by, at, keys } in groups {
        by.fetch(&keys, ctx, &mut |k, got| {
            let i = *at.get(k).ok_or_else(|| Error::corrupt("a fetch of a key not asked for"))?;
            raws[i] = Raw::Fetched(got?);
            Ok(())
        })?;
        if let Some(&i) = at.iter().find(|&&i| matches!(raws[i], Raw::Missing)) {
            return Err(Error::corrupt(format!("unit {} was not fetched", wants[i].unit.key)));
        }
    }
    Ok(())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::super::{
        Codec, Fetch, FileReader, Job, Piece, PieceReader, Plain, SegmentKind, Store, Stored, Unit, UnitMemo,
        read_files,
    };
    use crate::{ByteRange, Error, Result};
    use fs_inspect_io::{BlockSource, DynSource, NO_CONTEXT, ReadContext, RunBuf, SourceError};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    /// A volume of `i % 251` that logs each batch's runs and fails reads touching `bad`.
    #[derive(Debug)]
    struct Volume {
        data: Vec<u8>,
        bad: Vec<u64>,
        batches: Mutex<Vec<Vec<(u64, usize, usize)>>>,
        alone: AtomicUsize,
    }

    impl Volume {
        fn new(bad: &[u64]) -> Arc<Volume> {
            let data = (0..1u64 << 20).map(|i| (i % 251) as u8).collect();
            Arc::new(Volume { data, bad: bad.to_vec(), batches: Mutex::default(), alone: AtomicUsize::new(0) })
        }

        fn bytes(&self, at: u64, n: usize) -> Vec<u8> {
            self.data[at as usize..at as usize + n].to_vec()
        }

        /// Each batch: its runs (offset, length, parts).
        fn batches(&self) -> Vec<Vec<(u64, usize, usize)>> {
            self.batches.lock().unwrap().clone()
        }

        fn fill(&self, at: u64, buf: &mut [u8]) -> std::result::Result<(), SourceError> {
            let end = at + buf.len() as u64;
            if self.bad.iter().any(|&b| at <= b && b < end) {
                return Err(SourceError::from_error(Error::corrupt("a bad sector")));
            }
            buf.copy_from_slice(&self.data[at as usize..end as usize]);
            Ok(())
        }
    }

    impl BlockSource for Volume {
        fn read_exact_at(&self, at: u64, buf: &mut [u8], _: &ReadContext) -> std::result::Result<(), SourceError> {
            self.alone.fetch_add(1, Ordering::Relaxed);
            self.fill(at, buf)
        }
        fn size(&self) -> u64 {
            self.data.len() as u64
        }
        fn read_batch(&self, runs: &mut [RunBuf<'_>], _: &ReadContext) -> std::result::Result<(), SourceError> {
            self.batches.lock().unwrap().push(runs.iter().map(|r| (r.offset, r.buf.len(), r.parts.len())).collect());
            runs.iter_mut().try_for_each(|r| self.fill(r.offset, r.buf))
        }
    }

    /// Reverses its stored bytes; counts its calls.
    #[derive(Default)]
    struct Reversed(AtomicUsize);

    impl Codec for Reversed {
        fn decode(&self, _: u64, stored: &[u8], out: &mut [u8]) -> Result<()> {
            self.0.fetch_add(1, Ordering::Relaxed);
            out.iter_mut().zip(stored.iter().rev()).for_each(|(o, s)| *o = *s);
            Ok(())
        }
    }

    /// Gives `key` repeated `len` times; logs each call's keys.
    #[derive(Default)]
    struct Repeat {
        len: usize,
        calls: Mutex<Vec<Vec<u64>>>,
    }

    impl Fetch for Repeat {
        fn fetch(
            &self,
            keys: &[u64],
            _: &ReadContext,
            f: &mut dyn FnMut(usize, Result<Arc<Vec<u8>>>) -> Result<()>,
        ) -> Result<()> {
            self.calls.lock().unwrap().push(keys.to_vec());
            keys.iter().enumerate().try_for_each(|(i, &k)| f(i, Ok(Arc::new(vec![k as u8; self.len]))))
        }
    }

    fn piece(logical: u64, length: u64, store: Store) -> Piece {
        Piece { logical, length, store }
    }

    fn unit(key: u64, len: usize, stored: Stored, codec: Arc<dyn Codec>) -> Arc<Unit> {
        Arc::new(Unit { key, len, stored, codec })
    }

    /// Reads `reads` (offset, length) of `r` with one `read_ranges`.
    fn read(r: &dyn FileReader, reads: &[(u64, usize)]) -> Result<Vec<Vec<u8>>> {
        let mut bufs: Vec<Vec<u8>> = reads.iter().map(|&(_, n)| vec![0xEE; n]).collect();
        let mut v: Vec<(u64, &mut [u8])> = reads.iter().zip(&mut bufs).map(|(&(o, _), b)| (o, &mut b[..])).collect();
        r.read_ranges(&mut v, 4, NO_CONTEXT)?;
        Ok(bufs)
    }

    /// A read past the end of its stream is refused before anything is read, whichever way
    /// it comes in.
    #[test]
    fn a_read_past_the_end_is_an_invalid_argument() {
        let v = Volume::new(&[]);
        let r = PieceReader::new(Some(v.clone() as DynSource), 100, vec![piece(0, 100, Store::Data { physical: 0 })]);
        let r: &dyn FileReader = &r;
        for reads in [&[(0, 10), (95, 10)][..], &[(u64::MAX, 2)], &[(101, 0)]] {
            let e = read(r, reads).unwrap_err();
            assert_eq!(e.kind(), crate::ErrorKind::InvalidArgument, "{reads:?}: {e}");
        }
        let e = r.read_exact_at(90, &mut [0; 20], NO_CONTEXT).unwrap_err();
        assert_eq!(e.kind(), crate::ErrorKind::InvalidArgument, "{e}");
        let mut b = [0u8; 4];
        let e = read_files(&mut [Job::of(r, &mut [(98, &mut b[..])])], 1, NO_CONTEXT).unwrap_err();
        assert_eq!(e.kind(), crate::ErrorKind::InvalidArgument, "{e}");
        assert!(v.batches().is_empty());
        assert_eq!(r.read_at(98, &mut b, NO_CONTEXT).unwrap(), 2, "read_at stops at the end");
    }

    /// A call reading more than `BATCH_BYTES` times its depth is read in parts of at most that
    /// many bytes, cut on the piece grid; a smaller one is one batch.
    #[test]
    fn a_large_call_is_read_in_bounded_batches() {
        const MIB: u64 = 1 << 20;
        let v = Volume::new(&[]);
        let pieces = (0..3).map(|i| piece(i * MIB, MIB, Store::Data { physical: 0 })).collect();
        let r = PieceReader::new(Some(v.clone() as DynSource), 3 * MIB, pieces);
        let r: &dyn FileReader = &r;
        let batch_bytes = |v: &Volume| -> Vec<usize> {
            v.batches.lock().unwrap().drain(..).map(|b| b.iter().map(|r| r.1).sum()).collect()
        };
        let mut buf = vec![0u8; 2 * MIB as usize];
        r.read_ranges(&mut [(MIB / 2, &mut buf[..])], 1, NO_CONTEXT).unwrap();
        let half = (MIB / 2) as usize;
        assert_eq!(batch_bytes(&v), [half, 2 * half, half]);
        assert_eq!(buf[..half], v.bytes(MIB / 2, half)[..]);
        assert_eq!(buf[half..3 * half], v.bytes(0, 2 * half)[..]);
        r.read_ranges(&mut [(MIB / 2, &mut buf[..half])], 1, NO_CONTEXT).unwrap();
        assert_eq!(batch_bytes(&v), [half]);
        let (a, b) = buf.split_at_mut(MIB as usize);
        r.read_ranges(&mut [(0, a), (2 * MIB, b)], 1, NO_CONTEXT).unwrap();
        assert_eq!(batch_bytes(&v), [2 * half, 2 * half]);
    }

    /// Data, a unit stored on the volume and fetched units, in three reads: one batch of the
    /// volume, one fetch with every key, each unit decoded once.
    #[test]
    fn one_read_is_one_batch_and_one_fetch() {
        let v = Volume::new(&[]);
        let codec = Arc::new(Reversed::default());
        let fetched = Arc::new(Repeat { len: 100, ..Repeat::default() });
        let by: Arc<dyn Fetch> = fetched.clone();
        let stored = Stored::Ranges(vec![ByteRange::new(5000, 60), ByteRange::new(9000, 40)]);
        let encoded = unit(1, 100, stored, codec.clone());
        let f = |key| Stored::Fetched { by: by.clone(), key, shown: SegmentKind::Inline };
        let r = PieceReader::new(
            Some(v.clone() as DynSource),
            500,
            vec![
                piece(0, 100, Store::Data { physical: 200_000 }),
                piece(100, 100, Store::Unit { unit: encoded, at: 0 }),
                piece(200, 100, Store::Unit { unit: unit(7, 100, f(7), Arc::new(Plain)), at: 0 }),
                piece(300, 100, Store::Unit { unit: unit(9, 100, f(9), Arc::new(Plain)), at: 0 }),
                piece(400, 100, Store::Data { physical: 300_000 }),
            ],
        );
        let got = read(&r, &[(50, 100), (150, 200), (450, 50)]).unwrap();
        let mut stored = [v.bytes(5000, 60), v.bytes(9000, 40)].concat();
        stored.reverse();
        assert_eq!(got[0], [v.bytes(200_050, 50), stored[..50].to_vec()].concat());
        assert_eq!(got[1], [stored[50..].to_vec(), vec![7; 100], vec![9; 50]].concat());
        assert_eq!(got[2], v.bytes(300_050, 50));
        assert_eq!(v.batches().len(), 1, "{:?}", v.batches());
        assert_eq!(*fetched.calls.lock().unwrap(), [vec![7, 9]]);
        assert_eq!(codec.0.load(Ordering::Relaxed), 1);
        assert_eq!(v.alone.load(Ordering::Relaxed), 0);
        assert_eq!(
            (&r as &dyn FileReader).segments(NO_CONTEXT).unwrap().iter().map(|s| s.kind.clone()).collect::<Vec<_>>(),
            [
                SegmentKind::Data { physical: 200_000 },
                SegmentKind::Encoded { physical: vec![ByteRange::new(5000, 60), ByteRange::new(9000, 40)] },
                SegmentKind::Inline,
                SegmentKind::Data { physical: 300_000 },
            ]
        );
    }

    /// Volume bytes close together read as one run, those far apart as runs of their own; a
    /// read covering a unit whole gets it decoded in place.
    #[test]
    fn close_bytes_read_as_one_run() {
        let v = Volume::new(&[]);
        let codec = Arc::new(Reversed::default());
        let a = unit(1, 100, Stored::Ranges(vec![ByteRange::new(1000, 100)]), codec.clone());
        let b = unit(2, 100, Stored::Ranges(vec![ByteRange::new(1200, 100)]), codec.clone());
        let r = PieceReader::new(
            Some(v.clone() as DynSource),
            300,
            vec![
                piece(0, 100, Store::Unit { unit: a, at: 0 }),
                piece(100, 100, Store::Unit { unit: b, at: 0 }),
                piece(200, 100, Store::Data { physical: 900_000 }),
            ],
        );
        let got = read(&r, &[(0, 300)]).unwrap();
        let rev = |at| v.bytes(at, 100).into_iter().rev().collect::<Vec<_>>();
        assert_eq!(got[0], [rev(1000), rev(1200), v.bytes(900_000, 100)].concat());
        assert_eq!(v.batches(), [vec![(1000, 300, 2), (900_000, 100, 1)]]);
    }

    /// A unit two reads use is read and decoded once; one read in part is kept in the open
    /// stream's memo for its next read, which reads nothing. Read without one, it is read
    /// and decoded again.
    #[test]
    fn a_unit_is_read_once_and_kept_in_the_memo_when_read_in_part() {
        let v = Volume::new(&[]);
        let codec = Arc::new(Reversed::default());
        let u = unit(3, 100, Stored::Ranges(vec![ByteRange::new(4000, 100)]), codec.clone());
        let r = PieceReader::new(
            Some(v.clone() as DynSource),
            150,
            vec![piece(0, 50, Store::Unit { unit: u.clone(), at: 0 }), piece(100, 50, Store::Unit { unit: u, at: 50 })],
        );
        let mut want = v.bytes(4000, 100);
        want.reverse();
        let memo = UnitMemo::new();
        let with_memo = |reads: &[(u64, usize)]| {
            let mut bufs: Vec<Vec<u8>> = reads.iter().map(|&(_, n)| vec![0xEE; n]).collect();
            let mut v: Vec<(u64, &mut [u8])> =
                reads.iter().zip(&mut bufs).map(|(&(o, _), b)| (o, &mut b[..])).collect();
            read_files(&mut [Job::of(&r, &mut v).memo(&memo)], 4, NO_CONTEXT).map(|()| bufs)
        };
        let got = with_memo(&[(10, 20), (120, 20)]).unwrap();
        assert_eq!(got, [want[10..30].to_vec(), want[70..90].to_vec()]);
        assert_eq!(codec.0.load(Ordering::Relaxed), 1);
        assert_eq!(v.batches(), [vec![(4000, 100, 1)]]);
        let got = with_memo(&[(0, 50)]).unwrap();
        assert_eq!(got[0], want[..50]);
        assert_eq!(codec.0.load(Ordering::Relaxed), 1, "decoded again");
        assert_eq!(v.batches().len(), 1, "read again");
        let got = read(&r, &[(0, 50)]).unwrap();
        assert_eq!(got[0], want[..50]);
        assert_eq!(codec.0.load(Ordering::Relaxed), 2, "no memo: decoded again");
        assert_eq!(v.batches().len(), 2, "no memo: read again");
    }

    /// A batch that fails is read again an item at a time: a copy that does not read is read
    /// from the next; an item with none fails the read.
    #[test]
    fn a_failed_batch_is_read_again_item_by_item() {
        let v = Volume::new(&[10_050]);
        let r = PieceReader::new(
            Some(v.clone() as DynSource),
            200,
            vec![
                piece(0, 100, Store::Copies { physical: vec![10_000, 20_000] }),
                piece(100, 100, Store::Data { physical: 30_000 }),
            ],
        );
        let got = read(&r, &[(0, 200)]).unwrap();
        assert_eq!(got[0], [v.bytes(20_000, 100), v.bytes(30_000, 100)].concat());
        assert_eq!(v.batches().len(), 1);
        // The first copy, the second, the data.
        assert_eq!(v.alone.load(Ordering::Relaxed), 3);
        let bad =
            PieceReader::new(Some(v.clone() as DynSource), 100, vec![piece(0, 100, Store::Data { physical: 10_000 })]);
        assert!(read(&bad, &[(0, 100)]).is_err());
    }

    /// Holes and zeros read as zeros, held bytes as they are, an absent range fails; a
    /// layout that leaves a read's range out is damage.
    #[test]
    fn what_is_not_on_the_volume() {
        let held: Arc<[u8]> = Arc::from(&b"0123456789"[..]);
        let r = PieceReader::new(
            None,
            40,
            vec![
                piece(0, 10, Store::Held { bytes: held, at: 0 }),
                piece(10, 10, Store::Zero { physical: None }),
                piece(30, 10, Store::Absent),
            ],
        );
        assert_eq!(read(&r, &[(5, 20)]).unwrap()[0], [&b"56789"[..], &[0; 15]].concat());
        let e = read(&r, &[(25, 10)]).unwrap_err();
        assert_eq!(e.kind(), crate::ErrorKind::ContentUnavailable);
        // Volume bytes with no volume.
        let r = PieceReader::new(None, 10, vec![piece(0, 10, Store::Data { physical: 0 })]);
        assert!(read(&r, &[(0, 10)]).is_err());
    }
}
