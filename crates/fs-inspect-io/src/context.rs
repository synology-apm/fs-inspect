//! [`ReadContext`]: a caller's value carried, unread, from a file handle to the reads made for
//! its bytes.

use std::any::Any;
use std::sync::Arc;

/// A value of the caller's, handed to its source with every read made for the bytes of a file
/// through a handle carrying it, and with no other read. The library never looks inside: what
/// it means is between the caller and its source.
#[derive(Clone, Default)]
pub struct ReadContext(Option<Arc<dyn Any + Send + Sync>>);

/// The context of a read made for no caller's file: the library's own reads (opening a volume,
/// lookups, listings, metadata).
pub const NO_CONTEXT: &ReadContext = &ReadContext(None);

impl ReadContext {
    /// A context holding `value`.
    pub fn new<T: Any + Send + Sync>(value: T) -> ReadContext {
        ReadContext(Some(Arc::new(value)))
    }

    /// The value, when it is a `T`.
    pub fn get<T: Any>(&self) -> Option<&T> {
        self.0.as_deref()?.downcast_ref()
    }

    /// Whether it holds no value.
    pub fn is_none(&self) -> bool {
        self.0.is_none()
    }
}

/// Two contexts are equal when they are the same value (clones of one context), or both hold
/// none.
impl PartialEq for ReadContext {
    fn eq(&self, other: &ReadContext) -> bool {
        match (&self.0, &other.0) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (a, b) => a.is_none() && b.is_none(),
        }
    }
}

impl Eq for ReadContext {}

impl std::fmt::Debug for ReadContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() { "ReadContext(set)" } else { "ReadContext(none)" })
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    use crate::batch::{BATCH_BYTES, GAP_BYTES, plan, read_runs};
    use crate::{
        AlignedSource, BlockSource, CancelSource, CancelToken, CountingSource, DynSource, MemSource, OffsetSource,
        SourceError, SplitFileSource, checked,
    };
    use std::ops::Range;
    use std::sync::Mutex;

    struct Marker;

    /// Reads whole 512-byte blocks only, logging whether each read carried a [`Marker`].
    #[derive(Debug)]
    struct Leaf {
        inner: MemSource,
        marked: Mutex<Vec<bool>>,
        /// The runs of each batch handed to it.
        batches: Mutex<Vec<usize>>,
    }

    impl BlockSource for Leaf {
        fn read_exact_at(&self, offset: u64, buf: &mut [u8], ctx: &ReadContext) -> Result<(), SourceError> {
            assert!(offset.is_multiple_of(512) && buf.len().is_multiple_of(512), "an unaligned read reached the leaf");
            self.marked.lock().unwrap().push(ctx.get::<Marker>().is_some());
            self.inner.read_exact_at(offset, buf, ctx)
        }
        fn size(&self) -> u64 {
            self.inner.size()
        }
        fn alignment(&self) -> u32 {
            512
        }
        fn read_batch(&self, runs: &mut [crate::RunBuf<'_>], ctx: &ReadContext) -> Result<(), SourceError> {
            self.batches.lock().unwrap().push(runs.len());
            crate::batch::read_each(self, runs, ctx)
        }
    }

    fn leaf() -> Arc<Leaf> {
        Arc::new(Leaf {
            inner: MemSource::new(vec![7; 1 << 20]),
            marked: Mutex::new(Vec::new()),
            batches: Mutex::new(Vec::new()),
        })
    }

    /// Each wrapper, over `src`, and whether it takes unaligned reads.
    fn wrappers(src: &DynSource) -> Vec<(&'static str, DynSource, bool)> {
        vec![
            ("arc", Arc::new(src.clone()), false),
            ("checked", checked(src.clone()).unwrap(), true),
            ("aligned", Arc::new(AlignedSource::new(src.clone())), true),
            ("offset", Arc::new(OffsetSource::new(AlignedSource::new(src.clone()), 1000, 500_000).unwrap()), true),
            ("cancel", Arc::new(CancelSource::new(src.clone(), CancelToken::new())), false),
            ("counting", CountingSource::new(src.clone()), false),
            ("split", Arc::new(SplitFileSource::from_parts(vec![src.clone(), src.clone()])), false),
        ]
    }

    #[test]
    fn a_split_source_hands_each_segment_its_runs_as_one_batch() {
        let (a, b) = (leaf(), leaf());
        let split = SplitFileSource::from_parts(vec![a.clone() as DynSource, b.clone() as DynSource]);
        let seg = a.size();
        // A run within the first segment, one across the boundary (two parts), one within the
        // second.
        let mut bufs = [vec![0u8; 1024], vec![0u8; 4096], vec![0u8; 512]];
        let parts =
            [vec![Range { start: 0, end: 1024 }], vec![0..1024, 2048..4096], vec![Range { start: 0, end: 512 }]];
        let offsets = [0, seg - 2048, seg + 8192];
        let mut runs: Vec<crate::RunBuf<'_>> = (bufs.iter_mut().zip(&parts).zip(offsets))
            .map(|((buf, parts), offset)| crate::RunBuf { offset, buf, parts })
            .collect();
        split.read_batch(&mut runs, &ReadContext::new(Marker)).unwrap();
        for (name, l) in [("first", &a), ("second", &b)] {
            assert_eq!(*l.batches.lock().unwrap(), [2], "{name}");
            assert!(l.marked.lock().unwrap().iter().all(|&m| m), "{name}");
        }
        assert!(bufs.iter().zip(&parts).all(|(b, ps)| ps.iter().all(|p| b[p.clone()].iter().all(|&x| x == 7))));
    }

    #[test]
    fn every_wrapper_hands_a_batch_on_as_one() {
        let leaf = leaf();
        let src: DynSource = leaf.clone();
        for (name, w, unaligned) in wrappers(&src) {
            // Runs at a block boundary for the wrappers that pass reads on as they are, off it
            // for the others; the last with two parts.
            let at = if unaligned { 7 } else { 0 };
            let mut bufs = [vec![0u8; 1024], vec![0u8; 512], vec![0u8; 3072]];
            let parts =
                [vec![Range { start: 0, end: 1024 }], vec![Range { start: 0, end: 512 }], vec![512..1024, 2048..3072]];
            let mut runs: Vec<crate::RunBuf<'_>> = (bufs.iter_mut().zip(&parts).zip([0u64, 8192, 65536]))
                .map(|((buf, parts), o)| crate::RunBuf { offset: at + o, buf, parts })
                .collect();
            w.read_batch(&mut runs, &ReadContext::new(Marker)).unwrap();
            let batches = std::mem::take(&mut *leaf.batches.lock().unwrap());
            assert_eq!(batches.len(), 1, "{name}: {batches:?}");
            let filled = bufs.iter().zip(&parts).all(|(b, ps)| ps.iter().all(|p| b[p.clone()].iter().all(|&x| x == 7)));
            assert!(filled, "{name}");
            assert!(std::mem::take(&mut *leaf.marked.lock().unwrap()).iter().all(|&m| m), "{name}");
        }
    }

    #[test]
    fn every_wrapper_passes_the_context_on_widened_reads_parts_and_runs_too() {
        let leaf = leaf();
        let src: DynSource = leaf.clone();
        for (name, w, _) in wrappers(&src) {
            for (ctx, want) in [(ReadContext::new(Marker), true), (ReadContext::default(), false)] {
                let mut buf = vec![0; 3000];
                let parts: [Range<usize>; 2] = [10..700, 1500..2999];
                let aligned = matches!(name, "arc" | "cancel" | "counting" | "split");
                let at = if aligned { 512 } else { 7 };
                let len = if aligned { 2560 } else { 3000 };
                w.read_exact_at(at, &mut buf[..len], &ctx).unwrap();
                if !aligned {
                    crate::batch::read_parts(&w, at, &mut buf, &parts, &ctx).unwrap();
                    let runs = plan(vec![(at, 100, 0), (at + 5000, 100, 1)], BATCH_BYTES, GAP_BYTES);
                    read_runs::<_, SourceError>(&*w, &ctx, runs, &mut |_, b| {
                        assert!(b.is_some());
                        Ok(())
                    })
                    .unwrap();
                }
                let seen = std::mem::take(&mut *leaf.marked.lock().unwrap());
                assert!(!seen.is_empty() && seen.iter().all(|&m| m == want), "{name}: {seen:?}, want {want}");
            }
        }
    }

    #[test]
    fn get_is_typed_equality_is_identity_and_debug_shows_only_whether_it_is_set() {
        let ctx = ReadContext::new("sweep");
        assert_eq!(ctx.get::<&str>(), Some(&"sweep"));
        assert_eq!(ctx.get::<u32>(), None);
        assert!(!ctx.is_none() && NO_CONTEXT.is_none());
        assert_eq!(format!("{ctx:?} {:?}", NO_CONTEXT), "ReadContext(set) ReadContext(none)");
        assert_eq!(ctx.clone(), ctx);
        assert_ne!(ReadContext::new("sweep"), ctx);
        assert_ne!(&ctx, NO_CONTEXT);
        assert_eq!(&ReadContext::default(), NO_CONTEXT);
    }
}
