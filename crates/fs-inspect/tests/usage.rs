//! `FsHandle::usage` from the file systems' free counters (ext, XFS, APFS) agrees with their
//! maps on every fixture image of them: the free bytes are the map's unused bytes (on ext at
//! most those: the map also leaves out allocated blocks it need not read). The families are the
//! testkit's `USAGE_FAMILIES`: a recorded fixture's README names this test for them. A file
//! system without counters (NTFS) counts what its map lists unused, without the source's
//! say on where its data is.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use fs_inspect::Named;
use fs_inspect::io::{MemSource, SourceError};
use fs_inspect::{BlockClass, BlockSource, ByteRange, DiskSet, DiskSpec, OpenOptions, VolumeMapOptions};
use fs_inspect::{NO_CONTEXT, ReadContext};
use fs_inspect_testkit::disk::{self, DiskPart, TableKind};
use fs_inspect_testkit::sparse::SparseSource;
use fs_inspect_testkit::{Placement, ROOT, SyntheticVolume, VolumeSpec};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

fn images() -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for fs in fs_inspect_testkit::record::USAGE_FAMILIES {
        let Ok(dirs) = std::fs::read_dir(fs_inspect_testkit::fixture(fs)) else { continue };
        for d in dirs.flatten() {
            let Ok(files) = std::fs::read_dir(d.path()) else { continue };
            out.extend(files.flatten().map(|f| f.path()).filter(|p| p.extension().is_some_and(|e| e == "fsbs")));
        }
    }
    out.sort();
    out
}

#[test]
fn usage_counters_match_the_map() {
    let mut checked = 0;
    for path in images() {
        let src = SparseSource::open(&path);
        let Ok(set) = DiskSet::open(&[DiskSpec::source(Arc::new(src))], &OpenOptions::default(), None) else {
            continue;
        };
        for e in set.volumes(None).unwrap().iter().filter(|e| e.fs_kind.is_some()) {
            let Ok(vol) = set.open_volume(e.index, None) else { continue };
            let Ok(fs) = vol.browse(&fs_inspect::fs::BrowseOptions::default(), None) else { continue };
            let u = fs.usage(None).unwrap();
            let total = vol.info().fs.size;
            let map = vol.map(&VolumeMapOptions::default().with_default_excludes(false), None).unwrap();
            let unused: u64 = fs_inspect::range::intersect(map.ranges(BlockClass::Unused), [ByteRange::new(0, total)])
                .map(|r| r.length)
                .sum();
            // ext's counters count as used the allocated blocks the map need not read (the
            // never-used tail of an inode table), as `df` does.
            if e.fs_kind.is_some_and(|k| k.as_str().starts_with("ext")) {
                assert!(u.free_bytes <= unused, "{} volume {}: {u:?} > {unused}", path.display(), e.index.0);
            } else {
                assert_eq!(u.free_bytes, unused, "{} volume {}: {u:?}", path.display(), e.index.0);
            }
            assert_eq!(u.total_bytes, total);
            checked += 1;
        }
    }
    assert!(checked >= 10, "only {checked} volumes checked");
}

/// A disk image that says its second half holds no data, counting how often it is asked.
#[derive(Debug)]
struct HalfEmpty {
    inner: MemSource,
    asked: AtomicUsize,
}

impl BlockSource for HalfEmpty {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8], ctx: &ReadContext) -> Result<(), SourceError> {
        self.inner.read_exact_at(offset, buf, ctx)
    }
    fn size(&self) -> u64 {
        self.inner.size()
    }
    fn allocated_in(&self, range: ByteRange) -> Result<Option<Vec<ByteRange>>, SourceError> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        let half = self.size() / 2;
        Ok(Some(fs_inspect::range::intersect([range], [ByteRange::new(0, half)]).collect()))
    }
}

/// NTFS keeps no free counter: its usage is what its map lists unused, and the source is not
/// asked where its data is (that tells the map's data from zero, both used).
#[test]
fn usage_without_counters_is_the_map_s_unused_bytes() {
    let mut v = SyntheticVolume::format(VolumeSpec { clusters: 8192, ..Default::default() });
    for i in 0..20 {
        v.create_file(ROOT, &format!("f{i}"), 50_000 + i * 3000, i, Placement::Scattered);
    }
    let image = {
        let s = v.source();
        s.read_vec(0, s.size() as usize, NO_CONTEXT).unwrap()
    };
    let d = disk::disk_image(TableKind::Gpt, 512, &[DiskPart::primary(&image)]);
    let open = || {
        let src = Arc::new(HalfEmpty { inner: MemSource::new(d.image.clone()), asked: AtomicUsize::new(0) });
        let set = DiskSet::open(&[DiskSpec::source(src.clone()).raw()], &OpenOptions::default(), None).unwrap();
        let e = set.volumes(None).unwrap().iter().find(|e| e.fs_kind.is_some()).unwrap().index;
        (set.open_volume(e, None).unwrap(), src)
    };
    let (vol, src) = open();
    let fs = vol.browse(&fs_inspect::fs::BrowseOptions::default(), None).unwrap();
    let asked = src.asked.load(Ordering::Relaxed);
    let u = fs.usage(None).unwrap();
    assert_eq!(src.asked.load(Ordering::Relaxed), asked, "usage asked the source where its data is");
    let (vol, _) = open();
    let total = vol.info().fs.size;
    let map = vol.map(&VolumeMapOptions::default().with_default_excludes(false), None).unwrap();
    assert!(map.bytes(BlockClass::Zero) > 0, "the source's empty half is zero in the map");
    let unused: u64 = fs_inspect::range::intersect(map.ranges(BlockClass::Unused), [ByteRange::new(0, total)])
        .map(|r| r.length)
        .sum();
    assert_eq!((u.free_bytes, u.total_bytes), (unused, total));
    assert!(unused > 0 && unused < total, "{unused} of {total}");
}
