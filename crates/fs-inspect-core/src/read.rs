//! Reading a file's content. A reader ([`FileReader`]) says how its bytes are stored, as a
//! [`Layout`] of pieces: holes, data on the volume, bytes in memory, encoded [`Unit`]s.
//! Reading is the same for every reader (`impl dyn FileReader`, [`read_files`]): each read is
//! planned from the layout, all its volume bytes go to the source as one batch, and each unit
//! is read and decoded once. Also the readers drivers share ([`ExtentReader`] for data mapped
//! to volume ranges, [`MemReader`] for data held in metadata, [`PieceReader`] for pieces found
//! when the stream is opened), and the blocks of a mapped file handed on as they are read
//! ([`mapped_blocks`], for directories).

use crate::error::{Error, Result};
use crate::files::FileExtent;
use crate::range::ByteRange;
use fs_inspect_io::NO_CONTEXT;
use fs_inspect_io::batch::{BATCH_BYTES, GAP_BYTES, MAX_QUEUE_DEPTH, plan, read_runs};
use fs_inspect_io::{BlockSource, DynSource, ReadContext};
use std::ops::{ControlFlow, Range};
use std::sync::Arc;

mod exec;

/// What [`mapped_blocks`] hands each block: its logical offset and bytes; go on or stop.
pub type OnBlock<'a> = dyn FnMut(u64, &[u8]) -> Result<ControlFlow<()>> + 'a;

/// The blocks of `size` bytes at logical offsets `ats` of a file mapped by `extents` (sorted
/// by logical offset, not overlapping; their flags not looked at), each handed to `f` with
/// its offset, in the order of `ats`, until it breaks. A block may span extents; what no
/// extent maps reads as zeros.
///
/// The blocks are read a group at a time: one block, then twice as many each time, up to
/// [`BATCH_BYTES`] times the source's queue depth. A walk broken after its first entry reads
/// one block; a long one reads in large requests, several at once. A group's pieces are read
/// together ([`plan`]: close ones in one request); one that does not read with the others is
/// read alone when its block is handed, so an error belongs to its block and the blocks
/// before it are handed first. After a break nothing further is read.
pub fn mapped_blocks(
    src: &dyn BlockSource,
    extents: &[FileExtent],
    size: u64,
    ats: &mut dyn Iterator<Item = u64>,
    f: &mut OnBlock<'_>,
) -> Result<ControlFlow<()>> {
    let bs =
        usize::try_from(size).ok().filter(|&b| b > 0).ok_or_else(|| Error::limit(format!("{size}-byte blocks")))?;
    let depth = fs_inspect_io::queue_depth_of(src).clamp(1, MAX_QUEUE_DEPTH) as u64;
    let most = (BATCH_BYTES * depth / size).max(1) as usize;
    let (mut n, mut buf) = (1, Vec::new());
    loop {
        let group: Vec<u64> = (&mut *ats).take(n).collect();
        if group.is_empty() {
            return Ok(ControlFlow::Continue(()));
        }
        buf.clear();
        buf.resize(group.len() * bs, 0);
        // (volume offset, length, (offset in `buf`, volume offset, length)).
        let mut items = Vec::new();
        for (i, &at) in group.iter().enumerate() {
            let end = at.checked_add(size).ok_or_else(|| Error::corrupt(format!("a block at offset {at}")))?;
            let first = extents.partition_point(|e| e.logical_end() <= at);
            for e in extents[first..].iter().take_while(|e| e.logical < end) {
                let (s, t) = (e.logical.max(at), e.logical_end().min(end));
                if let (Some(p), true) = (e.physical, t > s) {
                    let off = p.checked_add(s - e.logical).ok_or_else(|| Error::corrupt("an extent past 2^64"))?;
                    items.push((off, t - s, (i * bs + (s - at) as usize, off, (t - s) as usize)));
                }
            }
        }
        let mut alone = Vec::new();
        read_runs::<_, Error>(src, NO_CONTEXT, plan(items, BATCH_BYTES, GAP_BYTES), &mut |piece, b| {
            let (o, _, len) = piece;
            match b {
                Some(b) => buf[o..o + len].copy_from_slice(b),
                None => alone.push(piece),
            }
            Ok(())
        })?;
        alone.sort_unstable_by_key(|p| p.0);
        let mut alone = alone.into_iter().peekable();
        for (i, &at) in group.iter().enumerate() {
            let block = i * bs..(i + 1) * bs;
            while let Some((o, off, len)) = alone.next_if(|p| p.0 < block.end) {
                src.read_exact_at(off, &mut buf[o..o + len], NO_CONTEXT)?;
            }
            if f(at, &buf[block])?.is_break() {
                return Ok(ControlFlow::Break(()));
            }
        }
        n = (n * 2).min(most);
    }
}

/// How one logical range of a stream is stored.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[non_exhaustive]
pub enum SegmentKind {
    /// Read from the volume at `physical`.
    Data { physical: u64 },
    /// Reads as zeros although the file system may hold space for it: an unwritten or
    /// preallocated extent (`physical` its space), data past the valid data length.
    Zero { physical: Option<u64> },
    /// Not allocated (sparse): reads as zeros.
    Hole,
    /// Held in metadata (resident, inline).
    Inline,
    /// Stored encoded (compressed): `physical` holds the encoded bytes of this range and
    /// maybe of its neighbours.
    Encoded { physical: Vec<ByteRange> },
    /// Stored more than once (a btrfs DUP profile): each of `physical` holds this range's
    /// bytes. No single mapping: leaving part of one copy out would lose it in the other.
    Copies { physical: Vec<ByteRange> },
    /// Not on the volume: held elsewhere (a cloud file's dehydrated range, kept by its sync
    /// provider). Reading it fails with [`ErrorKind::ContentUnavailable`](crate::ErrorKind).
    Absent,
}

/// One logical range of a stream ([`segments`](FileReader#method.segments)).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Segment {
    pub logical: u64,
    pub length: u64,
    pub kind: SegmentKind,
}

impl Segment {
    pub fn end(&self) -> u64 {
        self.logical.saturating_add(self.length)
    }

    /// The volume offset of the start of this range when it is mapped one to one (data, or
    /// zeros the file system holds space for).
    pub fn physical(&self) -> Option<u64> {
        match self.kind {
            SegmentKind::Data { physical } | SegmentKind::Zero { physical: Some(physical) } => Some(physical),
            _ => None,
        }
    }
}

/// The mapping of `segments` as [`FileExtent`]s: one-to-one mapped ranges at their physical
/// offset, the rest holes.
pub fn extents_of(segments: &[Segment]) -> Vec<FileExtent> {
    segments
        .iter()
        .map(|s| match s.physical() {
            Some(p) => FileExtent::mapped(s.logical, p, s.length),
            None => FileExtent::hole(s.logical, s.length),
        })
        .collect()
}

/// Bytes a file is copied and read ahead in, one piece at a time: pieces end on multiples of
/// it in the stream.
pub const PIECE: u64 = 1 << 20;

/// How a range of a stream is stored ([`FileReader::layout`]): what a read of it reads, and
/// what [`segments`](FileReader#method.segments) reports.
#[derive(Clone, Debug)]
pub struct Layout {
    /// The volume the pieces' physical offsets and ranges lie on; `None` when every piece is
    /// held in memory.
    pub source: Option<DynSource>,
    /// By logical offset, ascending and without gaps, covering the range asked (the first and
    /// last may reach past it).
    pub pieces: Vec<Piece>,
}

/// `length` bytes of a stream from `logical`, and where they are.
#[derive(Clone, Debug)]
pub struct Piece {
    pub logical: u64,
    pub length: u64,
    pub store: Store,
}

impl Piece {
    pub fn end(&self) -> u64 {
        self.logical.saturating_add(self.length)
    }
}

/// Where a [`Piece`]'s bytes are.
#[derive(Clone, Debug)]
pub enum Store {
    /// Not allocated (sparse): zeros.
    Hole,
    /// Zeros although the file system may hold space for them (`physical`): an unwritten or
    /// preallocated extent, data past the valid data length.
    Zero { physical: Option<u64> },
    /// Not on the volume: held elsewhere (a cloud file's dehydrated range). Reading it fails
    /// with [`ErrorKind::ContentUnavailable`](crate::ErrorKind).
    Absent,
    /// The bytes as they are, on the layout's source at `physical`.
    Data { physical: u64 },
    /// The bytes as they are at each of `physical` (a btrfs DUP profile): the first read, the
    /// next when it fails.
    Copies { physical: Vec<u64> },
    /// In memory (resident or inline data), from `at`.
    Held { bytes: Arc<[u8]>, at: usize },
    /// Bytes `at..` of `unit`, decoded.
    Unit { unit: Arc<Unit>, at: u64 },
}

/// Bytes stored encoded (a compression unit, a WOF chunk, a btrfs compressed extent, a ZFS
/// block): decoded whole, once per read however many pieces use it.
pub struct Unit {
    /// Which unit of its stream: the same key is the same unit, between reads too
    /// ([`UnitMemo`]).
    pub key: u64,
    /// Bytes it decodes to.
    pub len: usize,
    /// Where its stored bytes are.
    pub stored: Stored,
    /// How they decode.
    pub codec: Arc<dyn Codec>,
}

impl std::fmt::Debug for Unit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unit").field("key", &self.key).field("len", &self.len).field("stored", &self.stored).finish()
    }
}

/// Where a [`Unit`]'s stored bytes are.
pub enum Stored {
    /// On the layout's source, these ranges one after another.
    Ranges(Vec<ByteRange>),
    /// In memory.
    Held(Arc<[u8]>),
    /// What `by` gives for `key` (storage that is not volume byte ranges: a ZFS block, read
    /// from its vdevs and verified). `shown` is how [`segments`](FileReader#method.segments)
    /// reports it.
    Fetched { by: Arc<dyn Fetch>, key: u64, shown: SegmentKind },
}

impl std::fmt::Debug for Stored {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Stored::Ranges(r) => f.debug_tuple("Ranges").field(r).finish(),
            Stored::Held(b) => f.debug_tuple("Held").field(&b.len()).finish(),
            Stored::Fetched { key, shown, .. } => {
                f.debug_struct("Fetched").field("key", key).field("shown", shown).finish_non_exhaustive()
            }
        }
    }
}

/// How a [`Unit`]'s stored bytes decode.
pub trait Codec: Send + Sync {
    /// Unit `key` from its stored bytes into `out`, its decoded length, whole.
    fn decode(&self, key: u64, stored: &[u8], out: &mut [u8]) -> Result<()>;
}

/// The [`Codec`] of bytes stored as they are: copied, zeros past them.
#[derive(Debug, Clone, Copy)]
pub struct Plain;

impl Codec for Plain {
    fn decode(&self, _: u64, stored: &[u8], out: &mut [u8]) -> Result<()> {
        let n = stored.len().min(out.len());
        out[..n].copy_from_slice(&stored[..n]);
        out[n..].fill(0);
        Ok(())
    }
}

/// What gives the stored bytes of [`Stored::Fetched`] units.
pub trait Fetch: Send + Sync {
    /// The stored bytes of each of `keys`, read together, handed to `f` with the key's index
    /// (in any order). An error of one key is handed to `f`; an error of `f` ends the call.
    fn fetch(
        &self,
        keys: &[u64],
        ctx: &ReadContext,
        f: &mut dyn FnMut(usize, Result<Arc<Vec<u8>>>) -> Result<()>,
    ) -> Result<()>;
}

/// Decoded units an open stream keeps between its reads ([`Job::memo`]): those read only in
/// part, for the reads after (1 MiB in all). Whoever reads a stream more than once holds one.
pub struct UnitMemo(std::sync::Mutex<crate::memo::Lru<u64, Arc<Vec<u8>>>>);

impl UnitMemo {
    pub fn new() -> UnitMemo {
        UnitMemo(std::sync::Mutex::new(crate::memo::Lru::new(1 << 20)))
    }

    fn get(&self, key: u64) -> Option<Arc<Vec<u8>>> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&key)
    }

    fn insert(&self, key: u64, bytes: Arc<Vec<u8>>) {
        let n = bytes.len();
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(key, bytes, n);
    }
}

impl Default for UnitMemo {
    fn default() -> UnitMemo {
        UnitMemo::new()
    }
}

impl std::fmt::Debug for UnitMemo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnitMemo").finish_non_exhaustive()
    }
}

/// A stream's content: its length and how it is stored. Reading it is the same for every
/// reader (`impl dyn FileReader`): a reader says where its bytes are, not how to read them.
pub trait FileReader: crate::sealed::Reader + Send + Sync {
    /// Bytes in the stream.
    fn len(&self) -> u64;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// How `range` (within the stream, not empty) is stored. Every source read it makes,
    /// the structures read only to find the bytes included, carries `ctx`.
    fn layout(&self, range: Range<u64>, ctx: &ReadContext) -> Result<Layout>;
}

/// Reading a stream, the same for every [`FileReader`]: every read planned from its
/// [`layout`](FileReader::layout), its volume bytes handed to the source as one
/// [`read_batch`](BlockSource::read_batch), each unit read and decoded once ([`read_files`]).
/// These reads keep nothing between them: a reader of the stream's reads after builds its
/// [`Job`]s with a [`UnitMemo`].
impl dyn FileReader + '_ {
    /// Up to `buf.len()` bytes from `offset` into `buf`; how many (0 at or past the end).
    /// Holes and zero ranges read as zeros; an [`Absent`](SegmentKind::Absent) range fails
    /// with [`ErrorKind::ContentUnavailable`](crate::ErrorKind). Every source read carries
    /// `ctx`.
    pub fn read_at(&self, offset: u64, buf: &mut [u8], ctx: &ReadContext) -> Result<usize> {
        let n = self.len().saturating_sub(offset).min(buf.len() as u64) as usize;
        if n > 0 {
            read_files(&mut [Job::of(self, &mut [(offset, &mut buf[..n])])], 1, ctx)?;
        }
        Ok(n)
    }

    /// Exactly `buf.len()` bytes from `offset`;
    /// [`ErrorKind::InvalidArgument`](crate::ErrorKind) past the end.
    pub fn read_exact_at(&self, offset: u64, buf: &mut [u8], ctx: &ReadContext) -> Result<()> {
        read_files(&mut [Job::of(self, &mut [(offset, buf)])], 1, ctx)
    }

    /// Each of `reads` filled from the stream at its offset, as
    /// [`read_exact_at`](FileReader#method.read_exact_at) fills it, in any order, as
    /// [`read_files`] reads them: a read past the end is
    /// [`ErrorKind::InvalidArgument`](crate::ErrorKind); the reads do not overlap (the caller
    /// checks). Units decode `depth` at once.
    pub fn read_ranges(&self, reads: &mut [(u64, &mut [u8])], depth: usize, ctx: &ReadContext) -> Result<()> {
        read_files(&mut [Job::of(self, reads)], depth, ctx)
    }

    /// How the stream is stored, by logical offset, covering `0..len()` without gaps.
    pub fn segments(&self, ctx: &ReadContext) -> Result<Vec<Segment>> {
        let len = self.len();
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for p in self.layout(0..len, ctx)?.pieces {
            let (logical, end) = (p.logical, p.end().min(len));
            if end <= logical {
                continue;
            }
            push(&mut out, Segment { logical, length: end - logical, kind: p.store.shown(end - logical) });
        }
        Ok(out)
    }
}

impl Store {
    /// How a piece of `length` bytes stored so is reported ([`Segment`]).
    fn shown(&self, length: u64) -> SegmentKind {
        match self {
            Store::Hole => SegmentKind::Hole,
            Store::Zero { physical } => SegmentKind::Zero { physical: *physical },
            Store::Absent => SegmentKind::Absent,
            Store::Data { physical } => SegmentKind::Data { physical: *physical },
            Store::Copies { physical } => {
                SegmentKind::Copies { physical: physical.iter().map(|&p| ByteRange::new(p, length)).collect() }
            }
            Store::Held { .. } => SegmentKind::Inline,
            Store::Unit { unit, at } => match &unit.stored {
                Stored::Ranges(r) => SegmentKind::Encoded { physical: r.clone() },
                Stored::Held(_) => SegmentKind::Inline,
                Stored::Fetched { shown: SegmentKind::Data { physical }, .. } => {
                    SegmentKind::Data { physical: physical + at }
                }
                Stored::Fetched { shown, .. } => shown.clone(),
            },
        }
    }
}

/// One stream's part of a [`read_files`] call: how to find its layout, its reads, and the
/// memo of its open stream, if any.
pub struct Job<'a, 'b> {
    of: Of<'a>,
    reads: &'a mut [(u64, &'b mut [u8])],
    memo: Option<&'a UnitMemo>,
}

/// Where a [`Job`]'s layout comes from.
#[derive(Clone, Copy)]
enum Of<'a> {
    Reader(&'a (dyn FileReader + 'a)),
    /// Found already, holding every read.
    Laid(&'a Layout),
}

impl Of<'_> {
    fn layout(&self, range: Range<u64>, ctx: &ReadContext) -> Result<std::borrow::Cow<'_, Layout>> {
        match self {
            Of::Reader(r) => r.layout(range, ctx).map(std::borrow::Cow::Owned),
            Of::Laid(l) => Ok(std::borrow::Cow::Borrowed(l)),
        }
    }
}

impl std::fmt::Debug for Job<'_, '_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Job").field("reads", &self.reads.len()).finish_non_exhaustive()
    }
}

impl<'a, 'b> Job<'a, 'b> {
    /// The reads `reads` of `reader`.
    pub fn of(reader: &'a (dyn FileReader + 'a), reads: &'a mut [(u64, &'b mut [u8])]) -> Job<'a, 'b> {
        Job { of: Of::Reader(reader), reads, memo: None }
    }

    /// The reads `reads` of a stream laid out as `layout`, found already (a
    /// [`layout`](FileReader::layout) of a range holding every read).
    pub fn laid_out(layout: &'a Layout, reads: &'a mut [(u64, &'b mut [u8])]) -> Job<'a, 'b> {
        Job { of: Of::Laid(layout), reads, memo: None }
    }

    /// Units these reads use in part taken from `memo` and kept there for the stream's reads
    /// after.
    pub fn memo(self, memo: &'a UnitMemo) -> Job<'a, 'b> {
        Job { memo: Some(memo), ..self }
    }
}

impl Job<'_, '_> {
    /// Each read within the job's stream: [`ErrorKind::InvalidArgument`](crate::ErrorKind)
    /// otherwise. A job [laid out](Job::laid_out) already only has its reads' ends checked.
    fn check(&self) -> Result<()> {
        let len = match self.of {
            Of::Reader(r) => r.len(),
            Of::Laid(_) => u64::MAX,
        };
        for (at, buf) in self.reads.iter() {
            if at.checked_add(buf.len() as u64).is_none_or(|end| end > len) {
                return Err(Error::invalid_argument(format!(
                    "a {}-byte read at {at} of a {len}-byte stream",
                    buf.len()
                )));
            }
        }
        Ok(())
    }
}

/// The reads of several streams planned together, as
/// [`read_ranges`](FileReader#method.read_ranges) plans one stream's: their volume bytes
/// handed to each source as one [`read_batch`](BlockSource::read_batch), each [`Fetch`] asked
/// once, each unit decoded once (`depth` at once). A read past the end of its stream is
/// [`ErrorKind::InvalidArgument`](crate::ErrorKind), before anything is read; the reads of one
/// job do not overlap (the caller checks).
///
/// A call reading more than [`BATCH_BYTES`] times `depth` (at most [`MAX_QUEUE_DEPTH`]) is
/// planned and read in parts of about that many bytes, one after another, cut on the
/// [`PIECE`] grid where they can be: a large call does not become one unbounded batch.
pub fn read_files(jobs: &mut [Job<'_, '_>], depth: usize, ctx: &ReadContext) -> Result<()> {
    type Reads<'b> = Vec<(u64, &'b mut [u8])>;
    for job in jobs.iter() {
        job.check()?;
    }
    let cap = BATCH_BYTES * depth.clamp(1, MAX_QUEUE_DEPTH) as u64;
    let total: u64 = jobs.iter().flat_map(|j| j.reads.iter()).map(|(_, b)| b.len() as u64).sum();
    if total <= cap {
        return exec::read(jobs, depth, ctx);
    }
    let heads: Vec<(Of<'_>, Option<&UnitMemo>)> = jobs.iter().map(|j| (j.of, j.memo)).collect();
    // (job, offset, bytes) in parts of at most `cap` bytes.
    let mut parts: Vec<Vec<(usize, u64, &mut [u8])>> = vec![Vec::new()];
    let mut bytes = 0u64;
    for (j, job) in jobs.iter_mut().enumerate() {
        for (offset, buf) in job.reads.iter_mut() {
            let (mut at, mut rest): (u64, &mut [u8]) = (*offset, buf);
            while !rest.is_empty() {
                if bytes >= cap {
                    parts.push(Vec::new());
                    bytes = 0;
                }
                let mut n = (rest.len() as u64).min(cap - bytes);
                if n < rest.len() as u64 {
                    let grid = (at + n) / PIECE * PIECE;
                    if grid > at {
                        n = grid - at;
                    } else if bytes > 0 {
                        bytes = cap;
                        continue;
                    }
                }
                let (mine, tail) = std::mem::take(&mut rest).split_at_mut(n as usize);
                if let Some(p) = parts.last_mut() {
                    p.push((j, at, mine));
                }
                (rest, at, bytes) = (tail, at + n, bytes + n);
            }
        }
    }
    for part in parts {
        // Each job's reads of the part, by job.
        let mut reads: Vec<(usize, Reads<'_>)> = Vec::new();
        for (j, at, buf) in part {
            match reads.last_mut() {
                Some((k, r)) if *k == j => r.push((at, buf)),
                _ => reads.push((j, vec![(at, buf)])),
            }
        }
        let mut jobs: Vec<Job<'_, '_>> =
            reads.iter_mut().map(|(j, r)| Job { of: heads[*j].0, reads: r, memo: heads[*j].1 }).collect();
        exec::read(&mut jobs, depth, ctx)?;
    }
    Ok(())
}

/// A stream held in memory (resident, inline data).
#[derive(Debug, Clone)]
pub struct MemReader {
    data: Arc<[u8]>,
}

impl MemReader {
    pub fn new(data: Vec<u8>) -> MemReader {
        MemReader { data: data.into() }
    }
}

impl crate::sealed::Reader for MemReader {}

impl FileReader for MemReader {
    fn len(&self) -> u64 {
        self.data.len() as u64
    }

    fn layout(&self, _: Range<u64>, _: &ReadContext) -> Result<Layout> {
        let piece = Piece { logical: 0, length: self.len(), store: Store::Held { bytes: self.data.clone(), at: 0 } };
        Ok(Layout { source: None, pieces: vec![piece] })
    }
}

/// A stream laid out as a list of [`Piece`]s, found once when it is opened.
#[derive(Debug)]
pub struct PieceReader {
    source: Option<DynSource>,
    len: u64,
    /// By logical offset, covering `0..len` without gaps or overlap.
    pieces: Vec<Piece>,
}

impl PieceReader {
    /// `pieces` on `source` (by logical offset, without overlap) cut at `len`, the ranges they
    /// leave out holes. A piece overlapping the one before is left out.
    pub fn new(source: Option<DynSource>, len: u64, mut pieces: Vec<Piece>) -> PieceReader {
        pieces.sort_by_key(|p| p.logical);
        let mut out = Vec::with_capacity(pieces.len() + 1);
        let mut at = 0u64;
        for mut p in pieces {
            if p.logical < at || p.logical >= len || p.length == 0 {
                continue;
            }
            if p.logical > at {
                out.push(Piece { logical: at, length: p.logical - at, store: Store::Hole });
            }
            p.length = p.length.min(len - p.logical);
            at = p.end();
            out.push(p);
        }
        if len > at {
            out.push(Piece { logical: at, length: len - at, store: Store::Hole });
        }
        PieceReader { source, len, pieces: out }
    }
}

impl crate::sealed::Reader for PieceReader {}

impl FileReader for PieceReader {
    fn len(&self) -> u64 {
        self.len
    }

    fn layout(&self, range: Range<u64>, _: &ReadContext) -> Result<Layout> {
        let first = self.pieces.partition_point(|p| p.end() <= range.start);
        let pieces = self.pieces[first..].iter().take_while(|p| p.logical < range.end).cloned().collect();
        Ok(Layout { source: self.source.clone(), pieces })
    }
}

/// A stream mapped to volume ranges: [`Data`](SegmentKind::Data) segments read from the
/// volume, the rest as zeros, or failing as absent
/// ([`with_absent_holes`](Self::with_absent_holes)).
#[derive(Debug)]
pub struct ExtentReader {
    src: DynSource,
    len: u64,
    /// By logical offset, covering `0..len` without gaps.
    segments: Vec<Segment>,
}

impl ExtentReader {
    /// A `len`-byte stream on `src` (the volume) mapped by `extents` (sorted by logical
    /// offset, not overlapping): extents with any of `zero_flags` read as zeros, unmapped ranges
    /// are holes, and so is what lies past the last extent; extents past `len` are cut.
    pub fn new(src: DynSource, len: u64, extents: &[FileExtent], zero_flags: u32) -> Result<ExtentReader> {
        let mut segments = Vec::with_capacity(extents.len());
        let mut at = 0u64;
        for e in extents {
            if e.logical >= len {
                break;
            }
            if e.logical < at {
                return Err(Error::corrupt(format!("extent at logical offset {} overlaps the one before", e.logical)));
            }
            if e.logical > at {
                segments.push(Segment { logical: at, length: e.logical - at, kind: SegmentKind::Hole });
            }
            let length = e.length.min(len - e.logical);
            let kind = match e.physical {
                None => SegmentKind::Hole,
                Some(p) if e.flags & zero_flags != 0 => SegmentKind::Zero { physical: Some(p) },
                Some(p) => SegmentKind::Data { physical: p },
            };
            push(&mut segments, Segment { logical: e.logical, length, kind });
            at = e.logical + length;
        }
        if at < len {
            push(&mut segments, Segment { logical: at, length: len - at, kind: SegmentKind::Hole });
        }
        Ok(ExtentReader { src, len, segments })
    }

    /// As [`new`](Self::new), its holes [`Absent`](SegmentKind::Absent) instead: the
    /// unallocated ranges of a cloud file are data its provider holds, not zeros.
    pub fn with_absent_holes(mut self) -> ExtentReader {
        for s in &mut self.segments {
            if s.kind == SegmentKind::Hole {
                s.kind = SegmentKind::Absent;
            }
        }
        self
    }

    /// As [`new`](Self::new), the range from `valid` (the valid data length) to the end
    /// reading as zeros.
    pub fn with_valid_length(mut self, valid: u64) -> ExtentReader {
        if valid >= self.len {
            return self;
        }
        let mut out = Vec::with_capacity(self.segments.len() + 1);
        for s in self.segments {
            if s.end() <= valid {
                out.push(s);
                continue;
            }
            if s.logical < valid {
                let head = valid - s.logical;
                out.push(Segment { logical: s.logical, length: head, kind: s.kind.clone() });
                let tail_phys = s.physical().map(|p| p + head);
                push(&mut out, Segment { logical: valid, length: s.length - head, kind: zeroed(&s.kind, tail_phys) });
            } else {
                let phys = s.physical();
                push(&mut out, Segment { logical: s.logical, length: s.length, kind: zeroed(&s.kind, phys) });
            }
        }
        self.segments = out;
        self
    }
}

/// What a range of `kind` reads as past the valid data length.
fn zeroed(kind: &SegmentKind, physical: Option<u64>) -> SegmentKind {
    match kind {
        SegmentKind::Hole => SegmentKind::Hole,
        SegmentKind::Absent => SegmentKind::Absent,
        _ => SegmentKind::Zero { physical },
    }
}

/// Append `s` to `out`, joined to the last segment when it continues it (holes, unmapped
/// zeros, inline and absent ranges; data and zeros mapped contiguously).
pub fn push_segment(out: &mut Vec<Segment>, s: Segment) {
    push(out, s);
}

fn push(out: &mut Vec<Segment>, s: Segment) {
    if let Some(last) = out.last_mut()
        && last.end() == s.logical
    {
        let joined = match (&last.kind, &s.kind) {
            (SegmentKind::Hole, SegmentKind::Hole)
            | (SegmentKind::Inline, SegmentKind::Inline)
            | (SegmentKind::Absent, SegmentKind::Absent)
            | (SegmentKind::Zero { physical: None }, SegmentKind::Zero { physical: None }) => true,
            (SegmentKind::Data { physical: p }, SegmentKind::Data { physical: q })
            | (SegmentKind::Zero { physical: Some(p) }, SegmentKind::Zero { physical: Some(q) }) => {
                p.checked_add(last.length) == Some(*q)
            }
            _ => false,
        };
        if joined {
            last.length += s.length;
            return;
        }
    }
    out.push(s);
}

impl crate::sealed::Reader for ExtentReader {}

impl FileReader for ExtentReader {
    fn len(&self) -> u64 {
        self.len
    }

    fn layout(&self, range: Range<u64>, _: &ReadContext) -> Result<Layout> {
        let first = self.segments.partition_point(|s| s.end() <= range.start);
        let pieces = (self.segments[first..].iter())
            .take_while(|s| s.logical < range.end)
            .map(|s| {
                let store = match s.kind {
                    SegmentKind::Data { physical } => Store::Data { physical },
                    SegmentKind::Zero { physical } => Store::Zero { physical },
                    SegmentKind::Absent => Store::Absent,
                    _ => Store::Hole,
                };
                Piece { logical: s.logical, length: s.length, store }
            })
            .collect();
        Ok(Layout { source: Some(self.src.clone()), pieces })
    }
}

/// The error of a read of an absent range at `offset`.
pub fn absent(offset: u64) -> Error {
    Error::content_unavailable(format!("the data at offset {offset} is not on the volume (a dehydrated cloud file)"))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use fs_inspect_io::{CountingSource, MemSource};
    use std::sync::Arc;

    fn src() -> DynSource {
        Arc::new(MemSource::new((0..=255u8).cycle().take(64 * 1024).collect()))
    }

    #[test]
    fn extents_read_with_holes_zeros_and_valid_length() {
        let extents = [
            FileExtent::mapped(0, 100, 10),
            FileExtent { logical: 10, physical: Some(200), length: 10, flags: 1 },
            FileExtent::mapped(30, 300, 10),
        ];
        let r = ExtentReader::new(src(), 45, &extents, 1).unwrap();
        let r: &dyn FileReader = &r;
        let kinds: Vec<_> =
            r.segments(NO_CONTEXT).unwrap().into_iter().map(|s| (s.logical, s.length, s.kind)).collect();
        assert_eq!(
            kinds,
            [
                (0, 10, SegmentKind::Data { physical: 100 }),
                (10, 10, SegmentKind::Zero { physical: Some(200) }),
                (20, 10, SegmentKind::Hole),
                (30, 10, SegmentKind::Data { physical: 300 }),
                (40, 5, SegmentKind::Hole),
            ]
        );
        let mut buf = [0xAAu8; 64];
        assert_eq!(r.read_at(5, &mut buf, NO_CONTEXT).unwrap(), 40);
        assert_eq!(&buf[..5], &[105, 106, 107, 108, 109]);
        assert!(buf[5..25].iter().all(|&b| b == 0));
        assert_eq!(buf[25], 44);
        assert_eq!(r.read_at(45, &mut buf, NO_CONTEXT).unwrap(), 0);

        let v = ExtentReader::new(src(), 45, &extents, 1).unwrap().with_valid_length(35);
        let v: &dyn FileReader = &v;
        let segs = v.segments(NO_CONTEXT).unwrap();
        assert_eq!(segs[3], Segment { logical: 30, length: 5, kind: SegmentKind::Data { physical: 300 } });
        assert_eq!(segs[4], Segment { logical: 35, length: 5, kind: SegmentKind::Zero { physical: Some(305) } });
        let mut b = [0xAAu8; 10];
        v.read_exact_at(30, &mut b, NO_CONTEXT).unwrap();
        assert_eq!(b, [44, 45, 46, 47, 48, 0, 0, 0, 0, 0]);
        assert_eq!(extents_of(&segs)[1], FileExtent::mapped(10, 200, 10));
    }

    #[test]
    fn absent_ranges_fail_reads() {
        let extents = [FileExtent::mapped(0, 100, 10), FileExtent::mapped(20, 300, 10)];
        let r = ExtentReader::new(src(), 30, &extents, 0).unwrap().with_absent_holes();
        let r: &dyn FileReader = &r;
        assert_eq!(r.segments(NO_CONTEXT).unwrap()[1].kind, SegmentKind::Absent);
        let mut b = [0u8; 10];
        r.read_exact_at(0, &mut b, NO_CONTEXT).unwrap();
        r.read_exact_at(20, &mut b, NO_CONTEXT).unwrap();
        assert_eq!(r.read_exact_at(5, &mut b, NO_CONTEXT).unwrap_err().kind(), crate::ErrorKind::ContentUnavailable);
    }

    /// The blocks `mapped_blocks` hands over (offset, first byte, last byte), up to `stop`.
    fn walk(src: &dyn BlockSource, extents: &[FileExtent], ats: &[u64], stop: usize) -> Result<Vec<(u64, u8, u8)>> {
        let mut got = Vec::new();
        let _ = mapped_blocks(src, extents, 512, &mut ats.iter().copied(), &mut |at, b| {
            got.push((at, b[0], b[511]));
            Ok(if got.len() == stop { ControlFlow::Break(()) } else { ControlFlow::Continue(()) })
        })?;
        Ok(got)
    }

    /// 64 KiB whose sector `k` is all `k`.
    fn sectors() -> Arc<MemSource> {
        Arc::new(MemSource::new((0..128u8).flat_map(|k| [k; 512]).collect()))
    }

    #[test]
    fn mapped_blocks_with_holes_and_spans_in_order() {
        // Block 0 at sector 4, block 1 a hole, block 2 half sector 9 and half sector 20, and
        // block 3 half a hole.
        let extents = [
            FileExtent::mapped(0, 4 * 512, 512),
            FileExtent::mapped(1024, 9 * 512, 256),
            FileExtent::mapped(1280, 20 * 512 + 256, 256),
            FileExtent::mapped(1536, 30 * 512, 256),
        ];
        let got = walk(&*sectors(), &extents, &[0, 512, 1024, 1536], 100).unwrap();
        assert_eq!(got, [(0, 4, 4), (512, 0, 0), (1024, 9, 20), (1536, 30, 0)]);
        // In the order asked, not the volume's.
        let got = walk(&*sectors(), &extents, &[1024, 0], 100).unwrap();
        assert_eq!(got, [(1024, 9, 20), (0, 4, 4)]);
    }

    #[test]
    fn mapped_blocks_ramp_and_stop_at_a_break() {
        let extents = [FileExtent::mapped(0, 0, 64 << 10)];
        let ats: Vec<u64> = (0..128).map(|k| k * 512).collect();
        let reads = |stop| {
            let src = CountingSource::new(sectors());
            let got = walk(&*src, &extents, &ats, stop).unwrap();
            (got.len(), src.stats().reads, src.stats().bytes)
        };
        // One block for the first, then groups of 2, 4, ...
        assert_eq!(reads(1), (1, 1, 512));
        assert_eq!(reads(2), (2, 2, 3 * 512));
        assert_eq!(reads(4), (4, 3, 7 * 512));
        assert_eq!(reads(1000), (128, 8, 64 << 10));
    }

    #[test]
    fn mapped_blocks_a_failing_piece_fails_its_block() {
        use fs_inspect_io::test_util::FaultySource;
        // Blocks 1 and 2 are read together; sector 2 fails.
        let src = FaultySource::new(sectors(), 2 * 512..2 * 512 + 1);
        let extents = [FileExtent::mapped(0, 0, 64 << 10)];
        let ats = [0, 512, 1024, 1536];
        let mut got = Vec::new();
        let r = mapped_blocks(&src, &extents, 512, &mut ats.iter().copied(), &mut |at, b| {
            got.push((at, b[0]));
            Ok(ControlFlow::Continue(()))
        });
        assert!(r.is_err());
        assert_eq!(got, [(0, 0), (512, 1)]);
        // A break before it: no error.
        assert_eq!(walk(&src, &extents, &ats, 2).unwrap().len(), 2);
    }

    #[test]
    fn memory_streams_read() {
        let r = MemReader::new(b"hello".to_vec());
        let r: &dyn FileReader = &r;
        let mut b = [0u8; 8];
        assert_eq!(r.read_at(1, &mut b, NO_CONTEXT).unwrap(), 4);
        assert_eq!(&b[..4], b"ello");
        assert!(r.read_exact_at(3, &mut b, NO_CONTEXT).is_err());
        assert_eq!(r.segments(NO_CONTEXT).unwrap()[0].kind, SegmentKind::Inline);
    }
}
