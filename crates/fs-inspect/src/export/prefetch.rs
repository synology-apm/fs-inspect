//! Small files' content read together ([`Prefetch`]): a walk hands the exporter a batch of
//! entries, their streams opened; the small streams stored on the volume are read a window at
//! a time, all of a window's reads planned together ([`read_files`]): their volume bytes
//! handed to the volume as one batch, close ones merged, encoded ones decoded once, instead of
//! one file after the other.

use fs_inspect_core::Result;
use fs_inspect_core::ns::{NodeId, NodeInfo, NodeKind, StreamId};
use fs_inspect_core::read::{FileReader, Job, Layout, Store, read_files};
#[cfg(test)]
use fs_inspect_core::{NodeInfoExt, StatExt};
use fs_inspect_io::{DynSource, ReadContext};
use std::collections::{HashMap, VecDeque};

/// A stream's key: its file and which stream.
type Key = (NodeId, StreamId);

/// Streams of a batch read together, a window at a time.
#[derive(Default)]
pub(crate) struct Prefetch {
    /// The volume the streams are stored on (`None`: nothing is read ahead).
    src: Option<DynSource>,
    /// Units decoded at once.
    depth: usize,
    /// The batch's streams that read together, in list order, not fetched yet.
    queue: VecDeque<Planned>,
    /// Streams fetched, not taken yet: each one's bytes.
    got: HashMap<Key, Vec<u8>>,
    /// The context each read of the streams' bytes carries.
    ctx: ReadContext,
}

/// A stream to fetch: its length and how it is stored.
struct Planned {
    key: Key,
    len: u64,
    layout: Layout,
}

impl Prefetch {
    /// Longest stream read with others.
    pub(crate) const MAX_LEN: u64 = 256 << 10;
    /// Most bytes of streams read in one window.
    pub(super) const WINDOW: u64 = 8 << 20;

    /// Reads of `src`, each carrying `ctx`, `depth` units decoded at once.
    pub(crate) fn new(src: Option<DynSource>, depth: usize, ctx: &ReadContext) -> Prefetch {
        Prefetch { src, depth, ctx: ctx.clone(), ..Prefetch::default() }
    }

    /// Plan the streams of a batch's `infos` to read together (those of the nodes `keep`
    /// passes), in their order; what the batch before left is dropped.
    pub(crate) fn batch<'a>(
        &mut self,
        infos: impl IntoIterator<Item = &'a Option<Result<NodeInfo>>>,
        keep: impl Fn(&NodeInfo) -> bool,
    ) {
        self.queue.clear();
        self.got.clear();
        if self.src.is_none() {
            return;
        }
        for info in infos.into_iter().filter_map(|i| i.as_ref()?.as_ref().ok()) {
            if info.stat.kind != NodeKind::File || !keep(info) {
                continue;
            }
            for (id, reader) in &info.readers {
                let Ok(reader) = reader else { continue };
                let key = (info.stat.node, *id);
                if self.queue.iter().any(|p| p.key == key) {
                    // Another name of a file listed already.
                    continue;
                }
                if let Some(layout) = planned(&**reader, &self.ctx) {
                    self.queue.push_back(Planned { key, len: reader.len(), layout });
                }
            }
        }
    }

    /// The bytes of stream `key` when it reads with others: fetched with those after it in
    /// the batch, up to [`WINDOW`](Self::WINDOW) bytes (the window before dropped). `None`:
    /// not planned, or the window did not read (read it as any other). Only a cancel is an
    /// error.
    pub(crate) fn take(&mut self, key: Key) -> Result<Option<Vec<u8>>> {
        if let Some(b) = self.got.remove(&key) {
            return Ok(Some(b));
        }
        let Some(at) = self.queue.iter().position(|p| p.key == key) else { return Ok(None) };
        self.got.clear();
        self.queue.drain(..at);
        let mut window = Vec::new();
        let mut bytes = 0;
        while let Some(p) = self.queue.front()
            && (window.is_empty() || bytes + p.len <= Self::WINDOW)
        {
            bytes += p.len;
            window.extend(self.queue.pop_front());
        }
        let mut bufs: Vec<Vec<u8>> = window.iter().map(|p| vec![0; p.len as usize]).collect();
        let mut reads: Vec<[(u64, &mut [u8]); 1]> = bufs.iter_mut().map(|b| [(0, &mut b[..])]).collect();
        let mut jobs: Vec<Job<'_, '_>> =
            window.iter().zip(&mut reads).map(|(p, r)| Job::laid_out(&p.layout, &mut r[..])).collect();
        match read_files(&mut jobs, self.depth, &self.ctx) {
            Ok(()) => {}
            Err(e) if e.is_cancelled() => return Err(e),
            // Not read: each stream is read as any other.
            Err(_) => return Ok(None),
        }
        drop(jobs);
        for (p, buf) in window.into_iter().zip(bufs) {
            self.got.insert(p.key, buf);
        }
        Ok(self.got.remove(&key))
    }
}

/// How `reader` is stored when it reads with others: at most [`Prefetch::MAX_LEN`] bytes,
/// some of them on the volume, none absent (`None` else).
fn planned(reader: &dyn FileReader, ctx: &ReadContext) -> Option<Layout> {
    let len = reader.len();
    if len == 0 || len > Prefetch::MAX_LEN {
        return None;
    }
    let layout = reader.layout(0..len, ctx).ok()?;
    let stores = || layout.pieces.iter().map(|p| &p.store);
    let read = stores().any(|s| matches!(s, Store::Data { .. } | Store::Copies { .. } | Store::Unit { .. }));
    (read && !stores().any(|s| matches!(s, Store::Absent))).then_some(layout)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use fs_inspect_core::files::FileExtent;
    use fs_inspect_core::ns::Stat;
    use fs_inspect_core::read::{ExtentReader, MemReader};
    use fs_inspect_io::NO_CONTEXT;
    use fs_inspect_io::{CountingSource, MemSource};
    use std::sync::Arc;

    fn volume() -> DynSource {
        Arc::new(MemSource::new((0..64u64 << 20).map(|i| (i * 31 % 253) as u8).collect()))
    }

    /// The infos of a batch of one file per reader, file `10 + i` each.
    fn batch(readers: Vec<Box<dyn FileReader>>) -> Vec<Option<Result<NodeInfo>>> {
        let mut out = Vec::new();
        for (i, r) in readers.into_iter().enumerate() {
            let node = NodeId::new(0, 10 + i as u64);
            let mut info = NodeInfo::new(Stat::new(node, NodeKind::File, r.len()));
            info.readers = vec![(StreamId::MAIN, Ok(r))];
            out.push(Some(Ok(info)));
        }
        out
    }

    fn key(i: u64) -> Key {
        (NodeId::new(0, 10 + i), StreamId::MAIN)
    }

    #[test]
    fn holes_and_zeros_read_as_the_reader_reads_them() {
        let src = volume();
        // Data, a hole, zeros the file system holds space for, data again.
        let extents = [
            FileExtent::mapped(0, 8192, 4096),
            FileExtent { logical: 8192, physical: Some(1 << 20), length: 4096, flags: 1 },
            FileExtent::mapped(12288, 40960, 5000),
        ];
        let r = ExtentReader::new(src.clone(), 17288, &extents, 1).unwrap();
        let mut want = vec![0; 17288];
        (&r as &dyn FileReader).read_exact_at(0, &mut want, NO_CONTEXT).unwrap();
        let mut p = Prefetch::new(Some(src), 1, NO_CONTEXT);
        p.batch(&batch(vec![Box::new(r)]), |_| true);
        assert_eq!(p.take(key(0)).unwrap().unwrap(), want);
        // Taken once.
        assert!(p.take(key(0)).unwrap().is_none());
    }

    #[test]
    fn what_is_large_or_not_on_the_volume_is_left_out() {
        let src = volume();
        let inline: Box<dyn FileReader> = Box::new(MemReader::new(vec![1; 100]));
        let large = ExtentReader::new(src.clone(), Prefetch::MAX_LEN + 1, &[FileExtent::mapped(0, 0, 1 << 20)], 0);
        let holes = ExtentReader::new(src.clone(), 4096, &[], 0);
        let mut p = Prefetch::new(Some(src.clone()), 1, NO_CONTEXT);
        p.batch(&batch(vec![inline, Box::new(large.unwrap()), Box::new(holes.unwrap())]), |_| true);
        assert!(p.queue.is_empty());
        // Without a volume, nothing is planned.
        let mut p = Prefetch::new(None, 1, NO_CONTEXT);
        let r = ExtentReader::new(src, 10, &[FileExtent::mapped(0, 0, 10)], 0).unwrap();
        p.batch(&batch(vec![Box::new(r)]), |_| true);
        assert!(p.queue.is_empty());
    }

    #[test]
    fn a_window_holds_at_most_its_bytes() {
        let counting = CountingSource::new(volume());
        let src: DynSource = counting.clone();
        // 100 streams of 200 KiB, scattered (512 KiB apart): 40 in a window.
        let size = 200 << 10;
        let readers = (0..100u64)
            .map(|i| {
                let r = ExtentReader::new(src.clone(), size, &[FileExtent::mapped(0, i * (512 << 10), size)], 0);
                Box::new(r.unwrap()) as Box<dyn FileReader>
            })
            .collect();
        let mut p = Prefetch::new(Some(src), 1, NO_CONTEXT);
        p.batch(&batch(readers), |_| true);
        let per = (Prefetch::WINDOW / size) as usize;
        for i in 0..100 {
            assert!(p.take(key(i)).unwrap().is_some(), "stream {i}");
            let held: u64 = p.got.values().map(|b| b.len() as u64).sum();
            assert!(held <= Prefetch::WINDOW, "{held} bytes held");
            // A window is fetched when its first stream is taken.
            if (i as usize).is_multiple_of(per) {
                assert_eq!(p.got.len(), (per - 1).min(99 - i as usize), "after stream {i}");
            }
        }
        // Each stream read once (none merged: too far apart).
        assert_eq!(counting.stats().reads, 100);
    }

    /// A stream compressed with a codec that reverses its bytes.
    struct Reversed;

    impl fs_inspect_core::read::Codec for Reversed {
        fn decode(&self, _: u64, stored: &[u8], out: &mut [u8]) -> Result<()> {
            out.iter_mut().zip(stored.iter().rev()).for_each(|(o, s)| *o = *s);
            Ok(())
        }
    }

    /// Small encoded streams stored close together read as one volume read, each decoded.
    #[test]
    fn encoded_streams_read_together() {
        use fs_inspect_core::ByteRange;
        use fs_inspect_core::read::{Piece, PieceReader, Stored, Unit};
        let counting = CountingSource::new(volume());
        let src: DynSource = counting.clone();
        let whole = |at: u64, n: u64| {
            let mut b = vec![0u8; n as usize];
            src.read_exact_at(at, &mut b, NO_CONTEXT).unwrap();
            b
        };
        // 20 streams of 3000 bytes, each stored as one unit, 1000 bytes apart.
        let readers: Vec<Box<dyn FileReader>> = (0..20u64)
            .map(|i| {
                let stored = Stored::Ranges(vec![ByteRange::new(i * 4000, 3000)]);
                let unit = Arc::new(Unit { key: 0, len: 3000, stored, codec: Arc::new(Reversed) });
                let piece = Piece { logical: 0, length: 3000, store: Store::Unit { unit, at: 0 } };
                Box::new(PieceReader::new(Some(src.clone()), 3000, vec![piece])) as Box<dyn FileReader>
            })
            .collect();
        let mut p = Prefetch::new(Some(src.clone()), 4, NO_CONTEXT);
        p.batch(&batch(readers), |_| true);
        let wants: Vec<Vec<u8>> = (0..20u64).map(|i| whole(i * 4000, 3000).into_iter().rev().collect()).collect();
        let before = counting.stats().reads;
        for (i, want) in wants.iter().enumerate() {
            assert_eq!(&p.take(key(i as u64)).unwrap().unwrap(), want, "stream {i}");
        }
        assert_eq!(counting.stats().reads - before, 1);
    }
}
