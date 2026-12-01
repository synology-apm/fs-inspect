//! The change-tracking facade over a [`Volume`](fs_inspect::Volume) (feature `change`).

#![cfg(feature = "change")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use fs_inspect::change::{self, FileState, ScanContext, SnapshotHints};
use fs_inspect::{BlockClass, BlockSource, ByteRange, DiskSet, DiskSpec, OpenOptions, VolumeIndex, VolumeMapOptions};
use fs_inspect_testkit::sparse::SparseSource;
use std::sync::Arc;

/// The files a scan of `cx` by the volume's tracker reports, as text (`FileState` has no
/// equality of its own).
fn scanned(vol: &fs_inspect::Volume, cx: &ScanContext<'_>) -> Vec<String> {
    let tracker = change::tracker(vol, None).expect("ext has a tracker").unwrap();
    let mut session = tracker.begin().unwrap();
    let mut files = Vec::new();
    session.scan_files(cx, &mut |f: FileState| files.push(format!("{f:?}"))).unwrap();
    files
}

/// The scan [`change::scan_volume`] sets up reads what the driver layer's volume bytes and
/// on-disk file system would: the same files, without reaching into that layer.
#[test]
fn a_scan_volume_scans_as_the_driver_layer_does() {
    let src = SparseSource::open(fs_inspect_testkit::fixture("ext").join("linux").join("ext4.fsbs"));
    let set = DiskSet::open(&[DiskSpec::source(Arc::new(src)).raw()], &OpenOptions::default(), None).unwrap();
    let vol = set.open_volume(VolumeIndex(0), None).unwrap();
    let map = vol.map(&VolumeMapOptions::default(), None).unwrap();
    let allocated: Vec<ByteRange> = map.blocks(BlockClass::Used, None).unwrap().to_vec();
    let hints = SnapshotHints::default();

    let source = fs_inspect::unstable::volume_source(&vol);
    let scan = change::scan_volume(&vol, None).unwrap();
    assert_eq!(scan.readable(), source.size());
    let through_facade = scanned(&vol, &scan.context(&hints, &allocated));

    let fs = fs_inspect::unstable::filesystem(&vol).unwrap();
    let by_hand = scanned(&vol, &ScanContext::new(source, &fs, &hints, &allocated));

    assert!(!through_facade.is_empty());
    assert_eq!(through_facade, by_hand);
}
