//! Listings' entry stats ([`DirOptions::entry_stat`]) on volumes Windows made (`fixtures/ntfs`,
//! `fixtures/fat`, `fixtures/refs`), against the nodes' stats: FAT and exFAT give them from
//! the directory entries with no further read, NTFS from its index copies (reading only the
//! reserved records, which have none), ReFS from the records its directory rows hold. A
//! lookup gives each entry as the listing does.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use fs_inspect::fs::{DirOptions, EntryStat, FsHandle, NodeId, NodeKind, Want};
use fs_inspect::{DiskSet, DiskSpec, OpenOptions};
use fs_inspect_io::test_util::{Gate, GateSource};
use fs_inspect_testkit::sparse::SparseSource;
use std::sync::Arc;

fn browse(fs: &str, dir: &str, image: &str) -> (FsHandle, Arc<GateSource>) {
    let path = fs_inspect_testkit::fixture(fs).join(dir).join(format!("{image}.fsbs"));
    let src = Arc::new(GateSource::new(SparseSource::open(path), Gate::new(0)));
    let set = DiskSet::open(&[DiskSpec::source(src.clone())], &OpenOptions::default(), None).unwrap();
    let fs = (0..set.volumes(None).unwrap().len() as u32)
        .find_map(|v| {
            let vol = set.open_volume(fs_inspect::VolumeIndex(v), None).ok()?;
            vol.browse(&fs_inspect::fs::BrowseOptions::default(), None).ok()
        })
        .expect("a volume that browses");
    (fs, src)
}

fn bytes(src: &GateSource) -> u64 {
    src.reads().iter().map(|r| r.length).sum()
}

/// Every directory of the volume, the root first.
fn dirs(fs: &FsHandle) -> Vec<NodeId> {
    let mut out = vec![fs.roots(None).unwrap()[0].node];
    let mut at = 0;
    while at < out.len() {
        let d = out[at];
        at += 1;
        for l in fs.dir(d, &DirOptions::default(), None).read(usize::MAX, None).unwrap() {
            if l.kind() == Some(NodeKind::Dir) {
                out.push(l.entry.node);
            }
        }
    }
    out
}

/// Each directory listed with `opts`: the bytes the listings read, and each entry's node and
/// entry stat, else its stat (`None` without either).
fn list(
    fs: &FsHandle,
    src: &GateSource,
    dirs: &[NodeId],
    opts: &DirOptions,
) -> (u64, Vec<(NodeId, Option<EntryStat>)>) {
    let before = bytes(src);
    let mut out = Vec::new();
    for &d in dirs {
        for l in fs.dir(d, opts, None).read(usize::MAX, None).unwrap() {
            let stat = match l.entry_stat {
                Some(s) => Some(s.unwrap()),
                None => l.info.map(|i| EntryStat::from(&i.unwrap().stat)),
            };
            out.push((l.entry.node, stat));
        }
    }
    (bytes(src) - before, out)
}

/// Each entry of `dirs` looked up by name with entry stats: the entry and entry stat its
/// listing gives.
fn lookups_are_the_listing(fs: &FsHandle, dirs: &[NodeId]) {
    let opts = DirOptions::default().with_entry_stat(true);
    for &d in dirs {
        for l in fs.dir(d, &opts, None).read(usize::MAX, None).unwrap() {
            let found = fs.lookup(d, &l.entry.name, &opts, None).unwrap().unwrap();
            assert_eq!(found.entry, l.entry);
            assert_eq!(found.entry_stat.unwrap().unwrap(), l.entry_stat.unwrap().unwrap(), "{}", l.entry.name);
            assert_eq!((found.occurrence, found.info.is_none()), (1, true));
        }
    }
}

/// What `image` reads for names alone, entry stats and stats, and both views of its entries.
#[allow(clippy::type_complexity)]
fn measure(fs_name: &str, dir: &str, image: &str) -> ([u64; 3], Vec<(EntryStat, EntryStat)>) {
    let (fs, src) = browse(fs_name, dir, image);
    let all = dirs(&fs);
    let (names, unread) = list(&fs, &src, &all, &DirOptions::default());
    assert!(unread.iter().all(|(_, s)| s.is_none()), "names only by default");
    let (copied, got) = list(&fs, &src, &all, &DirOptions::default().with_entry_stat(true));
    lookups_are_the_listing(&fs, &all);
    // A fresh volume, so nothing the entry stats read is cached for the stats.
    let (fs, src) = browse(fs_name, dir, image);
    let (stated, want) = list(&fs, &src, &all, &DirOptions::default().with_want(Want::STAT));
    assert_eq!(got.len(), want.len());
    let pairs = got
        .into_iter()
        .zip(want)
        .map(|((gn, g), (wn, w))| {
            assert_eq!(gn, wn);
            (g.unwrap(), w.unwrap())
        })
        .collect();
    ([names, copied, stated], pairs)
}

/// FAT and exFAT: the entries are the stats, and listing them reads nothing more.
fn exact_from_the_entries(image: &str) {
    let ([names, copied, _], pairs) = measure("fat", "windows", image);
    assert_eq!(copied, names);
    for (got, want) in pairs {
        assert_eq!(got, want);
    }
}

#[test]
fn fat16() {
    exact_from_the_entries("fat16");
}
#[test]
fn fat32() {
    exact_from_the_entries("fat32");
}
#[test]
fn exfat() {
    exact_from_the_entries("exfat");
}

/// NTFS: the index copies give every entry's kind and presence; their sizes and times may lag
/// the records', so they are not compared. Only the reserved records (16 at most) are read.
#[test]
fn ntfs_4k() {
    let ([names, copied, stated], pairs) = measure("ntfs", "windows", "ntfs-4k");
    assert!(copied <= names + 16 * 4096 && copied < stated, "{names} {copied} {stated}");
    for (got, want) in pairs {
        assert_eq!((got.kind, got.presence), (want.kind, want.presence));
    }
}

/// ReFS: the directory rows hold the records, so entry stats are the stats, at the stats' cost.
#[test]
fn refs() {
    let ([_, copied, stated], pairs) = measure("refs", "windows", "ws2025");
    assert!(copied <= stated, "{copied} {stated}");
    for (got, want) in pairs {
        assert_eq!(got, want);
    }
}
