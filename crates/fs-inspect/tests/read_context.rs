//! The [`ReadContext`] of a file handle reaches the source with every read made for its
//! bytes, and with no other read (opening a file included): on every driver's browse fixture,
//! and through export, verify and read-ahead.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use fs_inspect::export::{ExportOptions, TarSink};
use fs_inspect::fs::{BrowseOptions, FsHandle, NodeId, NodeKind, StreamId, WalkOptions};
use fs_inspect::fs::{DirOptions, ReadAheadOptions, Want};
use fs_inspect::io::{RunBuf, SourceError};
use fs_inspect::verify::VerifyOptions;
use fs_inspect::{BlockSource, ByteRange, DiskSet, DiskSpec, DynSource, ErrorKind, OpenOptions, Volume};

use fs_inspect::{NO_CONTEXT, ReadContext};
use fs_inspect_testkit::sparse::SparseSource;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

/// The caller's value a recorded read may carry.
struct Marker;

/// One read the source was asked for.
#[derive(Debug, Clone, Copy)]
struct Read {
    offset: u64,
    len: usize,
    marked: bool,
}

/// A source that logs each read and whether it carried a [`Marker`].
#[derive(Debug)]
struct Recorder {
    inner: DynSource,
    log: Mutex<Vec<Read>>,
    /// The runs of each batch handed to it.
    batches: Mutex<Vec<usize>>,
}

impl Recorder {
    fn note(&self, offset: u64, len: usize, ctx: &ReadContext) {
        let marked = ctx.get::<Marker>().is_some();
        assert!(marked || ctx.is_none(), "a context the caller did not give");
        self.log.lock().unwrap().push(Read { offset, len, marked });
    }

    /// The reads logged since the last call.
    fn take(&self) -> Vec<Read> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }
}

impl BlockSource for Recorder {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8], ctx: &ReadContext) -> Result<(), SourceError> {
        self.note(offset, buf.len(), ctx);
        self.inner.read_exact_at(offset, buf, ctx)
    }
    fn read_batch(&self, runs: &mut [RunBuf<'_>], ctx: &ReadContext) -> Result<(), SourceError> {
        for r in runs.iter() {
            self.note(r.offset, r.buf.len(), ctx);
        }
        self.batches.lock().unwrap().push(runs.len());
        self.inner.read_batch(runs, ctx)
    }
    fn size(&self) -> u64 {
        self.inner.size()
    }
    fn alignment(&self) -> u32 {
        self.inner.alignment()
    }
    fn sector_size(&self) -> Option<u32> {
        self.inner.sector_size()
    }
    fn allocated_in(&self, range: ByteRange) -> Result<Option<Vec<ByteRange>>, SourceError> {
        self.inner.allocated_in(range)
    }
    fn queue_depth(&self) -> Option<NonZeroUsize> {
        self.inner.queue_depth()
    }
}

/// Every file system of the image `fixtures/<dir>/<name>.fsbs` (its volume and browsed), read
/// through one recorder: a set of its own, so nothing is cached from another call.
fn open(dir: &str, name: &str) -> (Arc<Recorder>, Vec<(Volume, FsHandle)>) {
    let inner = SparseSource::open(fs_inspect_testkit::fixture(dir).join(format!("{name}.fsbs")));
    let rec = Arc::new(Recorder { inner, log: Mutex::new(Vec::new()), batches: Mutex::new(Vec::new()) });
    let set = DiskSet::open(&[DiskSpec::source(rec.clone())], &OpenOptions::default(), None).unwrap();
    let fss = (set.volumes(None).unwrap().iter())
        .filter(|v| v.fs_kind.is_some())
        .map(|v| {
            let vol = set.open_volume(v.index, None).unwrap();
            let fs = vol.browse(&BrowseOptions::default(), None).unwrap();
            (vol, fs)
        })
        .collect::<Vec<_>>();
    assert!(!fss.is_empty(), "{dir}/{name}");
    (rec, fss)
}

/// Every regular file of `fs`, from each of its roots.
fn files(fs: &FsHandle) -> Vec<(String, NodeId)> {
    let mut out = Vec::new();
    for root in fs.roots(None).unwrap() {
        for batch in &fs.walker(root.node, &WalkOptions::default(), None).unwrap() {
            for w in batch.unwrap() {
                let Ok(st) = fs.stat(w.listed.entry.node, None) else { continue };
                if st.kind == NodeKind::File {
                    out.push((w.path, w.listed.entry.node));
                }
            }
        }
    }
    out
}

/// The whole main stream of `node` read through a handle with `ctx`: the reads its opening
/// made, and the reads its reading made. `None` for a file whose data is not on the volume (a
/// dehydrated cloud file).
fn read(rec: &Recorder, fs: &FsHandle, node: NodeId, ctx: &ReadContext) -> Option<(Vec<Read>, Vec<Read>)> {
    rec.take();
    let file = fs.open(node, StreamId::MAIN, None).unwrap().with_read_context(ctx.clone());
    let opening = rec.take();
    let mut n = 0;
    match file.copy_range(
        ByteRange::new(0, u64::MAX),
        &mut |_, b| {
            n += b.len();
            Ok(())
        },
        None,
    ) {
        Err(e) if e.kind() == ErrorKind::ContentUnavailable => return None,
        r => r.unwrap(),
    };
    let mut buf = vec![0; 4096.min(n)];
    if n > 0 {
        file.read_at((n - buf.len()) as u64, &mut buf, None).unwrap();
    }
    Some((opening, rec.take()))
}

const IMAGES: [(&str, &str); 9] = [
    ("ext/browse", "ext-browse"),
    ("xfs/browse", "xfs-browse"),
    ("btrfs/browse", "btrfs-browse"),
    ("zfs/browse", "zfs-browse"),
    ("apfs/browse", "apfs-browse"),
    ("ntfs/browse", "ntfs-browse"),
    ("refs/browse", "refs-browse"),
    ("fat/windows", "fat32"),
    ("fat/windows", "exfat"),
];

#[test]
fn a_file_s_reads_carry_its_context_and_no_other_read_does() {
    for (dir, name) in IMAGES {
        let (rec, fss) = open(dir, name);
        let mut marked = 0;
        for (_, fs) in &fss {
            let all = files(fs);
            assert!(rec.take().iter().all(|r| !r.marked), "{name}: opening and listing");
            for (path, node) in all {
                let ctx = ReadContext::new(Marker);
                let Some((opening, reading)) = read(&rec, fs, node, &ctx) else { continue };
                assert!(opening.iter().all(|r| !r.marked), "{name}{path}: opening");
                let plain: Vec<_> = reading.iter().filter(|r| !r.marked).collect();
                assert!(plain.is_empty(), "{name}{path}: read without its context: {plain:?}");
                marked += reading.len();
                let (_, again) = read(&rec, fs, node, NO_CONTEXT).unwrap();
                assert!(again.iter().all(|r| !r.marked), "{name}{path}: opened with none");
            }
        }
        // Some file's bytes came from the source, not all from its record.
        assert!(marked > 0, "{name}");
    }
}

/// Source ranges, sorted and merged.
fn merged(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (s, e) in ranges {
        match out.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}

/// What the reads of an image's files read, each file opened with a context: source ranges,
/// sorted and merged.
struct Data {
    /// Of every file.
    all: Vec<(u64, u64)>,
    /// Of the files that are not NTFS metafiles: `$MFT` read as a file holds the records every
    /// other operation reads as metadata.
    user: Vec<(u64, u64)>,
}

/// [`Data`] of `fixtures/<dir>/<name>.fsbs`.
fn data_ranges(dir: &str, name: &str) -> Data {
    let (rec, fss) = open(dir, name);
    let (mut all, mut user) = (Vec::new(), Vec::new());
    for (_, fs) in &fss {
        for (path, node) in files(fs) {
            let Some((_, reading)) = read(&rec, fs, node, &ReadContext::new(Marker)) else { continue };
            let ranges = reading.iter().map(|r| (r.offset, r.offset + r.len as u64));
            if path.contains("/$") {
                all.extend(ranges);
            } else {
                user.extend(ranges.clone());
                all.extend(ranges);
            }
        }
    }
    Data { all: merged(all), user: merged(user) }
}

/// How much of an operation's reads [`check`] knows to be file data.
#[derive(Clone, Copy, PartialEq)]
enum Expect {
    /// Every read that carries the context is for the data of a file walked, and some does.
    Walked,
    /// As `Walked`, but maybe none does (small files kept in their records).
    WalkedOrNone,
    /// Some read carries it, maybe for files no walk reaches (a verify reads every copy of
    /// every file block: of snapshots and extended-attribute directories too).
    Some,
}

/// `reads`, made by an operation given a context or not (`with`), against the file data of
/// [`data_ranges`]: with one, no read wholly inside a (non-metafile) file's data goes without
/// it, and as `expect` says; without one, none carries it.
fn check(what: &str, data: &Data, reads: &[Read], with: bool, expect: Expect) {
    let overlaps = |r: &Read| data.all.iter().any(|&(s, e)| r.offset < e && s < r.offset + r.len as u64);
    let inside = |r: &Read| data.user.iter().any(|&(s, e)| s <= r.offset && r.offset + r.len as u64 <= e);
    if !with {
        assert!(reads.iter().all(|r| !r.marked), "{what}: given no context");
        return;
    }
    let some = reads.iter().any(|r| r.marked);
    assert!(some || expect == Expect::WalkedOrNone, "{what}: no read carried the context");
    let stray: Vec<_> = reads.iter().filter(|r| r.marked && !overlaps(r)).collect();
    assert!(stray.is_empty() || expect == Expect::Some, "{what}: the context on reads of no file: {stray:?}");
    let dropped: Vec<_> = reads.iter().filter(|r| !r.marked && inside(r)).collect();
    assert!(dropped.is_empty(), "{what}: file data read without the context: {dropped:?}");
}

#[test]
fn export_verify_and_read_ahead_give_their_context_to_the_reads_of_file_data() {
    let mut ahead_marked = 0;
    for (dir, name) in IMAGES {
        let data = data_ranges(dir, name);
        for with in [true, false] {
            let ctx = if with { ReadContext::new(Marker) } else { ReadContext::default() };

            let (rec, fss) = open(dir, name);
            rec.take();
            for (_, fs) in &fss {
                let roots: Vec<_> =
                    (fs.roots(None).unwrap().iter()).map(|r| fs.resolve(r.root, "/", None).unwrap()).collect();
                let opts = ExportOptions::default().with_read_context(ctx.clone());
                fs.export(&roots, &mut TarSink::new(Vec::new()), &opts, None, None).unwrap();
            }
            check(&format!("{name}: export"), &data, &rec.take(), with, Expect::Walked);

            let (rec, fss) = open(dir, name);
            rec.take();
            for (vol, _) in &fss {
                let opts = VerifyOptions::default().with_data(true).with_read_context(ctx.clone());
                vol.verify(&opts, None).unwrap();
            }
            check(&format!("{name}: verify"), &data, &rec.take(), with, Expect::Some);

            // Every folder's files opened and read in turn: after the first, each small one is
            // read with a batch; every file handed carries the read-ahead's context.
            let (rec, fss) = open(dir, name);
            let (mut reads, mut batched) = (Vec::new(), 0);
            for (_, fs) in &fss {
                let ahead = fs.read_ahead(&ReadAheadOptions::default().with_read_context(ctx.clone()), None);
                for root in fs.roots(None).unwrap() {
                    let mut dirs = vec![root.node];
                    for batch in &fs.walker(root.node, &WalkOptions::default(), None).unwrap() {
                        let is_dir = |w: &&fs_inspect::fs::WalkEntry| w.listed.entry.kind == Some(NodeKind::Dir);
                        dirs.extend(batch.unwrap().iter().filter(is_dir).map(|w| w.listed.entry.node));
                    }
                    for d in dirs {
                        let want = DirOptions::default().with_want(Want::STAT);
                        let listing = fs.dir(d, &want, None).collect(None).unwrap();
                        rec.take();
                        for (i, l) in listing.entries().iter().enumerate() {
                            let file = l.info.as_ref().and_then(|i| i.as_ref().ok());
                            if file.is_some_and(|i| i.stat.kind == NodeKind::File) {
                                let file = ahead.open(&listing, i as u64, None).unwrap();
                                let whole = ByteRange::new(0, file.size());
                                // A cloud file's range not on the volume ends its copy.
                                let _ = file.copy_range(whole, &mut |_, _| Ok(()), None);
                            }
                        }
                        reads.extend(rec.take());
                    }
                }
                batched += ahead.stats().files_read;
            }
            // A batch of small files inline in their records (btrfs) reads no file data.
            check(&format!("{name}: read-ahead"), &data, &reads, with, Expect::WalkedOrNone);
            if with && batched > 0 {
                ahead_marked += reads.iter().filter(|r| r.marked).count();
            }
        }
    }
    assert!(ahead_marked > 0, "no read ahead carried the context");
}

/// Drivers whose files are all read straight from where they are mapped (or kept in their
/// records): nothing encoded or checked block by block.
const MAPPED: [&str; 4] = ["ext-browse", "xfs-browse", "fat32", "exfat"];

#[test]
fn read_ranges_fills_what_read_at_does_and_hands_mapped_data_over_as_one_batch() {
    for (dir, name) in IMAGES {
        let (rec, fss) = open(dir, name);
        let (mut checked, mut batched) = (0, 0);
        for (_, fs) in &fss {
            for (path, node) in files(fs) {
                let file = fs.open(node, StreamId::MAIN, None).unwrap().with_read_context(ReadContext::new(Marker));
                let size = file.size() as usize;
                let mut want = vec![0u8; size];
                let mut at = 0;
                while at < size {
                    match file.read_at(at as u64, &mut want[at..], None) {
                        Ok(n) => at += n,
                        Err(e) if e.kind() == ErrorKind::ContentUnavailable => break,
                        Err(e) => panic!("{name}{path}: {e}"),
                    }
                }
                if at < size {
                    continue;
                }
                // Out of order, with a gap left unread.
                let (third, half) = (size / 3, size / 2);
                let gap = third + (half - third) / 2;
                let mut got = vec![0xA5u8; size];
                let (head, rest) = got.split_at_mut(third);
                let (_, rest) = rest.split_at_mut(gap - third);
                let (mid, tail) = rest.split_at_mut(half - gap);
                let mut reads = [(half as u64, tail), (0, head), (gap as u64, mid)];
                rec.take();
                rec.batches.lock().unwrap().clear();
                file.read_ranges(&mut reads, None).unwrap();
                assert_eq!(&got[..third], &want[..third], "{name}{path}");
                assert_eq!(&got[gap..], &want[gap..], "{name}{path}");
                assert!(got[third..gap].iter().all(|&b| b == 0xA5), "{name}{path}: the gap was written");
                let logged = rec.take();
                let batches = std::mem::take(&mut *rec.batches.lock().unwrap());
                assert!(logged.iter().all(|r| r.marked), "{name}{path}: a read without the file's context");
                if MAPPED.contains(&name) {
                    assert!(batches.len() <= 1, "{name}{path}: {batches:?}");
                    assert_eq!(logged.len(), batches.iter().sum::<usize>(), "{name}{path}: a read outside the batch");
                }
                batched += usize::from(!batches.is_empty());
                checked += 1;
            }
        }
        assert!(checked > 0 && batched > 0, "{name}: {checked} files, {batched} batched");
    }
}

/// Handles of one opened file: making one reads nothing; each handle's reads carry its own
/// context, whichever handle read the same bytes before; the file opened carries none.
#[test]
fn each_handle_of_a_file_reads_with_its_own_context() {
    for (dir, name) in IMAGES {
        let (rec, fss) = open(dir, name);
        let mut compared = 0;
        for (_, fs) in &fss {
            for (path, node) in files(fs) {
                let plain = fs.open(node, StreamId::MAIN, None).unwrap();
                rec.take();
                let marked = plain.with_read_context(ReadContext::new(Marker));
                let other = marked.with_read_context(ReadContext::default());
                assert!(rec.take().is_empty(), "{name}{path}: making a handle read");
                assert_eq!((marked.size(), marked.stat().size), (plain.size(), plain.stat().size));
                let n = (plain.size() as usize).min(64 << 10);
                let mut bytes = [vec![0u8; n], vec![0u8; n], vec![0u8; n]];
                let mut logs = Vec::new();
                for (file, buf) in [&marked, &plain, &other].into_iter().zip(&mut bytes) {
                    match file.read_at(0, buf, None) {
                        Err(e) if e.kind() == ErrorKind::ContentUnavailable => break,
                        r => assert_eq!(r.unwrap(), n, "{name}{path}"),
                    }
                    logs.push(rec.take());
                }
                let [m, p, o] = logs.as_slice() else { continue };
                assert!(m.iter().all(|r| r.marked), "{name}{path}: the marked handle");
                assert!(p.iter().chain(o).all(|r| !r.marked), "{name}{path}: a handle without one");
                assert!(bytes[0] == bytes[1] && bytes[1] == bytes[2], "{name}{path}: handles read apart");
                compared += usize::from(!m.is_empty());
            }
        }
        assert!(compared > 0, "{name}");
    }
}

#[test]
fn read_ranges_refuses_reads_that_overlap_or_pass_the_end_before_reading() {
    let (rec, fss) = open("ext/browse", "ext-browse");
    let fs = &fss[0].1;
    let (_, node) =
        (files(fs).into_iter()).find(|(_, n)| fs.stat(*n, None).unwrap().size >= 8192).expect("a file of two blocks");
    let file = fs.open(node, StreamId::MAIN, None).unwrap();
    let size = file.size();
    rec.take();
    let (mut a, mut b) = (vec![0u8; 4096], vec![0u8; 4096]);
    let e = file.read_ranges(&mut [(0, &mut a), (4095, &mut b)], None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidArgument);
    let e = file.read_ranges(&mut [(size - 4095, &mut a)], None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidArgument);
    let e = file.read_ranges(&mut [(u64::MAX, &mut a)], None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidArgument);
    assert!(rec.take().is_empty(), "read before refusing");
    // Touching reads are apart; an empty read anywhere in the stream reads nothing.
    file.read_ranges(&mut [(4096, &mut b), (0, &mut a), (size, &mut [])], None).unwrap();
}
