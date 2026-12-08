//! Opening a folder's files with its small files read ahead together
//! ([`FsHandle::read_ahead`], [`ReadAhead::open`]).

use crate::{CancelToken, ReadContext};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use fs_inspect_core::memo::Lru;
use fs_inspect_core::ns::{NodeId, Stat, StreamId};

use crate::Result;
use crate::fs::{File, FsHandle, Listing};

/// How [`ReadAhead`] reads a folder's small files ahead.
///
/// The defaults suit a folder of many small files (a Windows `System32`). A smaller
/// `file_max` reads more often; a larger one reads files whole that the client does not
/// want. A larger `batch_bytes` saves few reads and takes longer. `kept_bytes` matters only
/// when a client opens a folder out of volume order.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReadAheadOptions {
    /// The largest file read ahead, in bytes (default 256 KiB).
    pub file_max: u64,
    /// Files read together at most (default 256).
    pub batch_files: usize,
    /// Bytes read together at most (default 8 MiB).
    pub batch_bytes: u64,
    /// Bytes of files read ahead kept until opened (default 64 MiB), within the process's
    /// [cache budget](crate::set_cache_budget); past it the least recently read go first.
    pub kept_bytes: u64,
    /// The context each read of the files' bytes carries (default none), and that of every
    /// [`File`] [`ReadAhead::open`] hands out: only a handle carrying it starts a batch.
    pub read_context: ReadContext,
}

fs_inspect_core::with_setters! { ReadAheadOptions {
    file_max / with_file_max: u64,
    batch_files / with_batch_files: usize,
    batch_bytes / with_batch_bytes: u64,
    kept_bytes / with_kept_bytes: u64,
    read_context / with_read_context: ReadContext,
} }

impl Default for ReadAheadOptions {
    fn default() -> Self {
        ReadAheadOptions {
            file_max: 256 << 10,
            batch_files: 256,
            batch_bytes: 8 << 20,
            kept_bytes: 64 << 20,
            read_context: ReadContext::default(),
        }
    }
}

/// An entry of the folder a file is opened in, in its listing's order (the order the
/// entries are on the volume): what [`ReadAhead::open`] reads ahead, as a [`Listing`]
/// gives them ([`Listing::siblings`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Sibling {
    pub node: NodeId,
    /// The size of its main stream.
    pub size: u64,
    /// Whether it is a regular file whose content is there to read (not a folder, a link,
    /// a file kept only in the cloud), listed with its stat or entry stat.
    pub readable: bool,
}

impl Sibling {
    pub(crate) fn new(node: NodeId, size: u64, readable: bool) -> Sibling {
        Sibling { node, size, readable }
    }
}

/// What a [`ReadAhead`] did so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReadAheadStats {
    /// Openings that found their file kept, read ahead by an earlier batch.
    pub hits: u64,
    /// The other openings: left to a batch, or not read ahead.
    pub misses: u64,
    /// Batches read.
    pub batches: u64,
    /// Files read in batches (each opened one included).
    pub files_read: u64,
    /// Bytes of them.
    pub bytes_read: u64,
    /// Bytes read ahead and dropped (past [`kept_bytes`](ReadAheadOptions::kept_bytes) or the
    /// cache budget, or by [`clear`](ReadAhead::clear)) before their file was opened.
    pub evicted_unread_bytes: u64,
    /// Files read ahead kept now, until opened.
    pub kept_files: u64,
    /// Bytes of them.
    pub kept_bytes: u64,
}

/// How the files of one folder are being opened.
#[derive(Debug)]
struct Opening {
    /// The place in the listing of the first file opened (read alone).
    first: usize,
    /// Where the next batch starts: what is before it was read.
    next: usize,
}

/// A file read ahead and not opened yet: its stat from the batch's read of its record, and
/// its main stream.
type Kept = (Stat, Arc<[u8]>);

/// What opening a file comes to without reading.
enum Settled {
    Kept(Box<Kept>),
    Alone,
    /// Read with a batch of the folder being opened so.
    Batch(Arc<Mutex<Opening>>),
}

/// Folders' openings remembered at most (each a few dozen bytes).
const OPENINGS: usize = 1 << 14;

/// A file system's files opened with their folder's small files read ahead
/// ([`FsHandle::read_ahead`]).
///
/// A client copying a folder (`cp -r`, robocopy, Finder) opens its files one after another,
/// each costing a record read and a data read, in an order of its own (FUSE and NFS list by
/// file id, ProjFS by name). [`open`](Self::open) hands each file as a [`File`]. The first file
/// of a folder opened is opened alone. Once another is, the first read of a small file not
/// found kept reads the folder's small files not read yet in listing order (the order they are
/// on the volume), [`batch_files`](ReadAheadOptions::batch_files) files and
/// [`batch_bytes`](ReadAheadOptions::batch_bytes) bytes at a time with that file, together
/// (their records in one pass, their data in merged windows), and keeps the others until
/// opened. So a whole folder is read once in volume order whatever order the client asks in. A batch reads ahead only into the room left of
/// [`kept_bytes`](ReadAheadOptions::kept_bytes): a client opening a folder out of volume order
/// gets its file read with no others once that is full, rather than files read ahead and not
/// opened yet pushed out to be read again.
///
/// A folder's batches are read one at a time: a batch started meanwhile waits, and then finds
/// its file kept, so no file is read twice. Cheap to clone (the clones share everything) and to
/// share between threads (`Send + Sync`). A batch reads under the read-ahead's token (given to
/// [`FsHandle::read_ahead`]), the token given to [`open`](Self::open) and the token of the
/// read of the [`File`] that runs it: any one's cancel stops it.
#[derive(Debug, Clone)]
pub struct ReadAhead {
    shared: Arc<Shared>,
}

/// What the clones of a [`ReadAhead`], and the files it hands out with a batch pending,
/// share.
#[derive(Debug)]
struct Shared {
    fs: FsHandle,
    opts: ReadAheadOptions,
    kept: Mutex<Lru<NodeId, Kept>>,
    openings: Mutex<Lru<NodeId, Arc<Mutex<Opening>>>>,
    hits: AtomicU64,
    misses: AtomicU64,
    batches: AtomicU64,
    files_read: AtomicU64,
    bytes_read: AtomicU64,
    /// Bytes kept and then taken by their opening.
    taken: AtomicU64,
    /// Its token (the handle's and the one given to [`FsHandle::read_ahead`]): every file it
    /// hands out reads under it.
    call: Option<fs_inspect_io::CancelToken>,
}

/// `m` locked, whether or not a thread panicked holding it.
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl FsHandle {
    /// Open this file system's files with their folder's small files read ahead, as `opts`
    /// say ([`ReadAhead::open`]). Nothing is read here.
    pub fn read_ahead(&self, opts: &ReadAheadOptions, cancel: Option<&CancelToken>) -> ReadAhead {
        fs_inspect_io::cancel::with_handle(self.cancel.as_ref(), cancel, || {
            let kept = usize::try_from(opts.kept_bytes).unwrap_or(usize::MAX);
            ReadAhead {
                shared: Arc::new(Shared {
                    fs: self.clone(),
                    opts: opts.clone(),
                    kept: Mutex::new(Lru::new(kept)),
                    openings: Mutex::new(Lru::new(OPENINGS * size_of::<Opening>())),
                    hits: AtomicU64::new(0),
                    misses: AtomicU64::new(0),
                    batches: AtomicU64::new(0),
                    files_read: AtomicU64::new(0),
                    bytes_read: AtomicU64::new(0),
                    taken: AtomicU64::new(0),
                    call: fs_inspect_io::cancel::call_token(),
                }),
            }
        })
    }
}

/// A batch a [`File`] handed out by [`ReadAhead::open`] reads its bytes with, not run yet.
pub(crate) struct Pending {
    shared: Arc<Shared>,
    opening: Arc<Mutex<Opening>>,
    siblings: Arc<[Sibling]>,
    index: usize,
}

impl Pending {
    /// The context a handle carries to run it.
    pub(crate) fn context(&self) -> &ReadContext {
        &self.shared.opts.read_context
    }

    /// Run it: the file's main stream, read with the next batch of its folder (or found kept,
    /// read by the batch this one waited for); `None` when the batch could not read it. A
    /// cancel is an error that leaves the folder's next batch to start where this one did;
    /// the batch may then be run again.
    pub(crate) fn run(&self) -> Result<Option<Arc<[u8]>>> {
        self.shared.batch(&self.opening, &self.siblings, self.index)
    }
}

impl ReadAhead {
    /// Entry `index` of `listing`, a file being opened, as a [`File`] of its main stream whose
    /// reads carry [`read_context`](ReadAheadOptions::read_context).
    ///
    /// A file a batch already read is handed at once with the bytes and [`Stat`] that batch
    /// read (the read-ahead drops its own copy). A small file that is not the first one opened
    /// in its folder is handed with its stat (its listing's, or read from its record here when
    /// the listing holds only its entry stat), its bytes to be read with the next batch of the
    /// folder's small files by its first read that carries the read-ahead's context (the
    /// others in the batch are kept for their opening); a handle with another context
    /// ([`File::with_read_context`]) starts no batch and takes only bytes a batch already
    /// read. Any other file is opened as [`FsHandle::open`] opens it, which reads its record
    /// here. Only a listing read with each entry's stat or entry stat has files read ahead
    /// ([`Listing::siblings`]). Pass the same listing of a folder (or one with the same
    /// entries in the same order) for every file opened in it.
    ///
    /// Errors: an `index` out of the listing
    /// ([`InvalidArgument`](crate::ErrorKind::InvalidArgument)); a node that is not a regular
    /// file, as [`FsHandle::open`] reports it; a cancel of the read-ahead's token or `cancel`
    /// ([`Cancelled`](crate::ErrorKind::Cancelled)). The handed file reads under both tokens.
    pub fn open(&self, listing: &Listing, index: u64, cancel: Option<&CancelToken>) -> Result<File> {
        let s = &self.shared;
        fs_inspect_io::cancel::with_handle(s.call.as_ref(), cancel, || {
            let index = usize::try_from(index).unwrap_or(usize::MAX);
            let siblings = listing.siblings();
            let me = *Shared::sibling(siblings, index)?;
            fs_inspect_io::cancel::check_call()?;
            let ctx = s.opts.read_context.clone();
            let settled = s.settle(listing.dir(), index, &me);
            let hit = matches!(settled, Settled::Kept(_));
            (if hit { &s.hits } else { &s.misses }).fetch_add(1, Ordering::Relaxed);
            let listed = listing.entries().get(index).and_then(|e| e.info.as_ref()?.as_ref().ok());
            match (settled, listed) {
                (Settled::Kept(kept), _) => {
                    let (stat, data) = *kept;
                    Ok(File::of_data(&s.fs, me.node, stat, data, ctx))
                }
                (Settled::Batch(opening), listed) => {
                    let pending = Pending { shared: s.clone(), opening, siblings: siblings.clone(), index };
                    File::of_batch(&s.fs, me.node, listed.map(|i| i.stat.clone()), pending, ctx)
                }
                (Settled::Alone, _) => Ok(s.fs.open(me.node, StreamId::MAIN, None)?.with_read_context(ctx)),
            }
        })
    }

    /// Let go of how folder `dir` is being opened: its next opening is a first one again.
    /// Its files kept stay until opened or dropped.
    pub fn forget(&self, dir: NodeId) {
        lock(&self.shared.openings).remove(&dir);
    }

    /// Let go of every folder and everything kept.
    pub fn clear(&self) {
        lock(&self.shared.openings).clear();
        lock(&self.shared.kept).clear();
    }

    /// Whether `node`'s content is kept, read ahead and not opened yet.
    pub fn is_kept(&self, node: NodeId) -> bool {
        lock(&self.shared.kept).contains(&node)
    }

    /// What it did so far.
    pub fn stats(&self) -> ReadAheadStats {
        let s = &self.shared;
        let (kept_files, held) = {
            let kept = lock(&s.kept);
            (kept.len() as u64, kept.bytes() as u64)
        };
        let bytes_read = s.bytes_read.load(Ordering::Relaxed);
        ReadAheadStats {
            hits: s.hits.load(Ordering::Relaxed),
            misses: s.misses.load(Ordering::Relaxed),
            batches: s.batches.load(Ordering::Relaxed),
            files_read: s.files_read.load(Ordering::Relaxed),
            bytes_read,
            evicted_unread_bytes: bytes_read.saturating_sub(s.taken.load(Ordering::Relaxed) + held),
            kept_files,
            kept_bytes: held,
        }
    }
}

impl Shared {
    fn sibling(siblings: &[Sibling], index: usize) -> Result<&Sibling> {
        siblings.get(index).ok_or_else(|| {
            crate::Error::invalid_argument(format!(
                "read ahead: index {index} of a folder of {} entries",
                siblings.len()
            ))
        })
    }

    fn take(&self, node: NodeId) -> Option<Kept> {
        let kept = lock(&self.kept).remove(&node)?;
        self.taken.fetch_add(kept.1.len() as u64, Ordering::Relaxed);
        Some(kept)
    }

    fn small(&self, s: &Sibling) -> bool {
        s.readable && s.size <= self.opts.file_max
    }

    /// What can be settled of opening `me` (`index` in folder `dir`) without reading. The
    /// first opening of a folder is remembered here.
    fn settle(&self, dir: NodeId, index: usize, me: &Sibling) -> Settled {
        if !me.readable {
            return Settled::Alone;
        }
        if let Some(kept) = self.take(me.node) {
            return Settled::Kept(Box::new(kept));
        }
        let mut openings = lock(&self.openings);
        let Some(opening) = openings.get(&dir) else {
            let o = Arc::new(Mutex::new(Opening { first: index, next: 0 }));
            openings.insert(dir, o, size_of::<Opening>());
            return Settled::Alone;
        };
        if self.small(me) { Settled::Batch(opening) } else { Settled::Alone }
    }

    /// Entry `index` of `siblings` read with the next batch of its folder (`opening`), the
    /// others kept; or found kept, read by the batch this one waited for. `None` when the batch
    /// could not read it.
    fn batch(&self, opening: &Mutex<Opening>, siblings: &[Sibling], index: usize) -> Result<Option<Arc<[u8]>>> {
        let me = *Self::sibling(siblings, index)?;
        let small = |s: &Sibling| self.small(s);
        let mut walk = lock(opening);
        // Read by the batch this one waited for.
        if let Some((_, data)) = self.take(me.node) {
            return Ok(Some(data));
        }
        let mut run = vec![me.node];
        let mut next = walk.next;
        {
            let kept = lock(&self.kept);
            // Read ahead only into the room left to keep: what is read ahead past it would
            // push out files read ahead and not opened yet, to be read again (a client
            // opening a folder out of volume order). The rest is read once room is freed.
            let room = self.opts.kept_bytes.saturating_sub(kept.bytes() as u64);
            let mut ahead = 0;
            let limit = room.min(self.opts.batch_bytes.saturating_sub(me.size));
            while next < siblings.len() && run.len() < self.opts.batch_files {
                let s = &siblings[next];
                if small(s) && next != index && next != walk.first && !kept.contains(&s.node) {
                    if ahead + s.size > limit {
                        break;
                    }
                    ahead += s.size;
                    run.push(s.node);
                }
                next += 1;
            }
        }
        let start = std::mem::replace(&mut walk.next, next);
        let mut out: Vec<Option<crate::fs::Whole>> = vec![None; run.len()];
        for (i, content) in self.fs.read_many(&run, &self.opts.read_context, None) {
            match content {
                // Failed as a whole: the next batch starts where this one did.
                Err(e) if e.is_cancelled() => {
                    walk.next = start;
                    return Err(e);
                }
                // `read_many` hands each index of `run` once.
                content => out[i] = content.ok(),
            }
        }
        self.batches.fetch_add(1, Ordering::Relaxed);
        let mut wanted = None;
        let mut kept = lock(&self.kept);
        for (node, got) in run.into_iter().zip(out) {
            let Some((stat, data)) = got else { continue };
            self.files_read.fetch_add(1, Ordering::Relaxed);
            self.bytes_read.fetch_add(data.len() as u64, Ordering::Relaxed);
            let data: Arc<[u8]> = data.into();
            if node == me.node {
                wanted = Some(data);
            } else {
                let cost = data.len();
                kept.insert(node, (stat, data), cost);
            }
        }
        if let Some(data) = &wanted {
            self.taken.fetch_add(data.len() as u64, Ordering::Relaxed);
        }
        Ok(wanted)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::ErrorKind;
    use crate::fs::{DirOptions, Want};
    use crate::testns::MemNs;
    use std::sync::atomic::AtomicUsize;

    /// A folder made by [`folder`]: the handle, each file's bytes, the volume's read
    /// counter, and the readers the file system opened.
    struct Folder {
        fs: FsHandle,
        datas: Vec<Vec<u8>>,
        counting: Arc<fs_inspect_io::CountingSource>,
        opens: Arc<AtomicUsize>,
        infos_read: Arc<Mutex<Vec<u64>>>,
    }

    impl Folder {
        /// Volume reads and readers opened so far.
        fn reads(&self) -> (u64, usize) {
            (self.counting.stats().reads, self.opens.load(Ordering::Relaxed))
        }

        /// Records read so far.
        fn records(&self) -> usize {
            lock(&self.infos_read).len()
        }

        /// The folder listed as `opts` say.
        fn listing(&self, opts: &DirOptions) -> Listing {
            self.fs.dir(DIR, opts, None).collect(None).unwrap()
        }

        /// The folder listed with each entry's stat.
        fn stats(&self) -> Listing {
            self.listing(&DirOptions::default().with_want(Want::STAT))
        }
    }

    /// A size of [`folder`] that makes a directory.
    const SUBDIR: u64 = u64::MAX;

    /// A folder (node 1) of `sizes.len()` entries (nodes 100...): a file of each size, laid
    /// out one after another on a 4 MiB volume in listing order, or a directory for
    /// [`SUBDIR`].
    fn folder(sizes: &[u64]) -> Folder {
        let mut ns = MemNs::new();
        let mut at = 64 << 10;
        let mut datas = Vec::new();
        for (i, &size) in sizes.iter().enumerate() {
            let id = 100 + i as u64;
            if size == SUBDIR {
                ns.dir(1, &format!("d{i}"), id);
                datas.push(Vec::new());
                continue;
            }
            let data: Vec<u8> = (0..size).map(|b| (b * 7 + id * 13) as u8).collect();
            ns.file(1, &format!("f{i}"), id, &data).place(id, at);
            at += size.next_multiple_of(4096);
            datas.push(data);
        }
        let counting = std::cell::OnceCell::new();
        ns.volume(4 << 20, |s| {
            let c = fs_inspect_io::CountingSource::new(s);
            counting.set(c.clone()).unwrap();
            c
        });
        let (opens, infos_read) = (ns.opens.clone(), ns.infos_read.clone());
        Folder { fs: ns.handle(), datas, counting: counting.into_inner().unwrap(), opens, infos_read }
    }

    const DIR: NodeId = NodeId::new(0, 1);

    /// The whole stream of `f`, read through [`File::read_at`].
    fn content(f: &File) -> Vec<u8> {
        let mut buf = vec![0; f.size() as usize];
        let mut at = 0;
        while at < buf.len() {
            let n = f.read_at(at as u64, &mut buf[at..], None).unwrap();
            assert!(n > 0, "short at {at}");
            at += n;
        }
        buf
    }

    fn kept(ahead: &ReadAhead, listing: &Listing) -> Vec<usize> {
        let siblings = listing.siblings();
        (0..siblings.len()).filter(|&i| ahead.is_kept(siblings[i].node)).collect()
    }

    /// Opened backwards: the first alone, from the second on the folder's small files read
    /// together in listing order and kept until opened.
    #[test]
    fn small_files_of_a_folder_opened_are_read_ahead_together() {
        let f = folder(&[0, 3000, 5000, 7000]);
        let l = f.stats();
        let ahead = f.fs.read_ahead(&ReadAheadOptions::default(), None);
        assert_eq!(content(&ahead.open(&l, 3, None).unwrap()), f.datas[3], "the first opened, alone");
        assert!(kept(&ahead, &l).is_empty() && ahead.stats().batches == 0);
        let second = ahead.open(&l, 2, None).unwrap();
        assert!(kept(&ahead, &l).is_empty(), "nothing read before the file is");
        assert_eq!(content(&second), f.datas[2]);
        assert_eq!(kept(&ahead, &l), [0, 1]);
        assert_eq!(content(&ahead.open(&l, 1, None).unwrap()), f.datas[1]);
        assert_eq!(content(&ahead.open(&l, 0, None).unwrap()), f.datas[0]);
        assert!(kept(&ahead, &l).is_empty());
        let s = ahead.stats();
        assert_eq!((s.hits, s.misses, s.batches, s.files_read, s.bytes_read), (2, 2, 1, 3, 8000));
        assert_eq!(s.evicted_unread_bytes, 0);
        // The folder read to its end: opened again, each is read in a batch of its own.
        assert_eq!(content(&ahead.open(&l, 1, None).unwrap()), f.datas[1]);
        assert!(kept(&ahead, &l).is_empty());
        assert_eq!(ahead.stats().batches, 2);
        // Forgotten, its next opening is a first one.
        ahead.forget(DIR);
        assert_eq!(content(&ahead.open(&l, 2, None).unwrap()), f.datas[2]);
        assert_eq!(ahead.stats().batches, 2, "opened alone");
        assert_eq!(content(&ahead.open(&l, 1, None).unwrap()), f.datas[1]);
        assert_eq!(ahead.stats().batches, 3);
    }

    /// Opening reads nothing but for a file opened alone; a file a batch serves is read with
    /// no record read and no reader opened of its own (the batch's reads only), and holds the
    /// stat the batch read.
    #[test]
    fn a_file_a_batch_serves_is_opened_and_read_without_a_record_read_or_a_reader() {
        let f = folder(&[3000, SUBDIR, 3000, 1 << 20, 3000]);
        let l = f.stats();
        let ahead = f.fs.read_ahead(&ReadAheadOptions::default(), None);
        let (records, opens) = (f.records(), f.reads().1);
        let first = ahead.open(&l, 0, None).unwrap();
        assert_eq!((f.records(), f.reads().1), (records + 1, opens + 1), "opened alone: its record read");
        assert_eq!(ahead.open(&l, 1, None).unwrap_err().kind(), ErrorKind::IsADirectory);
        ahead.open(&l, 3, None).unwrap();
        let (records, before) = (f.records(), f.reads());
        let batched = ahead.open(&l, 2, None).unwrap();
        assert_eq!((f.records(), f.reads()), (records, before), "settled without reading");
        assert_eq!((batched.size(), batched.stat().size), (3000, 3000), "the listing's stat");
        assert_eq!(content(&batched), f.datas[2]);
        assert_eq!(content(&first), f.datas[0]);
        // The batch read the records of 2 and 4 and opened their readers; nothing more.
        assert_eq!((f.records() - records, f.reads().1 - before.1), (2, 2));
        let (records, before) = (f.records(), f.reads());
        let kept = ahead.open(&l, 4, None).unwrap();
        assert_eq!(content(&kept), f.datas[4]);
        assert_eq!(kept.stat().node, NodeId::new(0, 104));
        assert_eq!(kept.stat().size, 3000, "the stat the batch read");
        assert_eq!((f.records(), f.reads()), (records, before), "served from memory");
        assert_eq!(ahead.open(&l, 9, None).unwrap_err().kind(), ErrorKind::InvalidArgument);
        let s = ahead.stats();
        assert_eq!((s.hits, s.misses, s.batches, s.files_read), (1, 4, 1, 2));
    }

    /// Only a handle carrying the read-ahead's context starts a batch; one with another
    /// context reads alone, and takes the bytes a batch already read.
    #[test]
    fn a_handle_of_another_context_starts_no_batch_but_takes_what_one_read() {
        let f = folder(&[3000, 3000, 3000, 3000]);
        let l = f.stats();
        let mine = ReadContext::new(1u32);
        let ahead = f.fs.read_ahead(&ReadAheadOptions::default().with_read_context(mine.clone()), None);
        ahead.open(&l, 0, None).unwrap();
        let batched = ahead.open(&l, 1, None).unwrap();
        let other = batched.with_read_context(ReadContext::new(2u32));
        let opens = f.reads().1;
        assert_eq!(content(&other), f.datas[1]);
        assert_eq!(ahead.stats().batches, 0, "another context starts no batch");
        assert_eq!(f.reads().1, opens + 1, "it reads alone, through a reader");
        assert_eq!(content(&batched.with_read_context(mine.clone())), f.datas[1], "a clone of the context starts it");
        assert_eq!(ahead.stats().batches, 1);
        assert_eq!(kept(&ahead, &l), [2, 3]);
        let (opens, reads) = (f.reads().1, f.counting.stats().reads);
        assert_eq!(content(&batched.with_read_context(ReadContext::new(3u32))), f.datas[1]);
        let kept = ahead.open(&l, 2, None).unwrap().with_read_context(ReadContext::default());
        assert_eq!(content(&kept), f.datas[2]);
        assert_eq!((f.reads().1, f.counting.stats().reads), (opens, reads), "bytes read are served to any handle");
    }

    /// The layout of a file a batch is pending for opens its reader, once; it runs no batch.
    #[test]
    fn extents_of_a_batched_file_open_its_reader_once() {
        let f = folder(&[3000, 5000, 3000]);
        let l = f.stats();
        let ahead = f.fs.read_ahead(&ReadAheadOptions::default(), None);
        ahead.open(&l, 0, None).unwrap();
        let batched = ahead.open(&l, 1, None).unwrap();
        let opens = f.reads().1;
        let extents = batched.extents(None).unwrap();
        assert_eq!(extents.iter().map(|e| e.range.length).sum::<u64>(), 5000);
        batched.extents(None).unwrap();
        assert!(batched.available(crate::ByteRange::new(0, 5000), None).unwrap());
        assert_eq!(f.reads().1, opens + 1, "one reader");
        assert_eq!(ahead.stats().batches, 0);
        assert_eq!(content(&batched), f.datas[1]);
        assert_eq!(ahead.stats().batches, 1);
    }

    /// A listing of names only has nothing read ahead: every file is opened alone.
    #[test]
    fn a_listing_of_names_only_batches_nothing() {
        let f = folder(&[3000, 3000, 3000]);
        let l = f.listing(&DirOptions::default());
        let ahead = f.fs.read_ahead(&ReadAheadOptions::default(), None);
        for i in 0..3 {
            assert_eq!(content(&ahead.open(&l, i, None).unwrap()), f.datas[i as usize]);
        }
        let s = ahead.stats();
        assert_eq!((s.batches, s.files_read, s.misses), (0, 0, 3));
    }

    /// A listing of entry stats reads ahead as one of stats, a batched file's record read
    /// when it is opened, for its stat; a file the batch kept is opened with no record read.
    #[test]
    fn a_listing_of_entry_stats_batches_with_each_opened_record_read() {
        let f = folder(&[3000, 3000, 3000]);
        let l = f.listing(&DirOptions::default().with_entry_stat(true));
        assert!(l.entries().iter().all(|e| e.info.is_none()));
        let ahead = f.fs.read_ahead(&ReadAheadOptions::default(), None);
        ahead.open(&l, 0, None).unwrap();
        let before = f.records();
        let batched = ahead.open(&l, 1, None).unwrap();
        assert_eq!(f.records(), before + 1, "its record read for its stat");
        assert_eq!(batched.stat().size, 3000);
        assert_eq!(content(&batched), f.datas[1]);
        assert_eq!(ahead.stats().batches, 1);
        let before = f.records();
        let kept = ahead.open(&l, 2, None).unwrap();
        assert_eq!(f.records(), before, "kept: no record read");
        assert_eq!(content(&kept), f.datas[2]);
    }

    /// Two files opened before either is read: the first one's batch reads the second too, and
    /// the second's own read then takes those bytes, with no batch of its own.
    #[test]
    fn a_file_opened_before_its_batch_ran_takes_what_the_batch_read() {
        let f = folder(&[3000, 3000, 3000]);
        let l = f.stats();
        let ahead = f.fs.read_ahead(&ReadAheadOptions::default(), None);
        ahead.open(&l, 0, None).unwrap();
        let (first, second) = (ahead.open(&l, 1, None).unwrap(), ahead.open(&l, 2, None).unwrap());
        assert_eq!(content(&first), f.datas[1]);
        let reads = f.reads();
        assert_eq!(content(&second), f.datas[2]);
        assert_eq!(f.reads(), reads, "nothing read again");
        let s = ahead.stats();
        assert_eq!((s.batches, s.files_read), (1, 2));
    }

    /// A cancelled batch reads nothing ahead and leaves the folder's next batch where it
    /// started; the file's next read runs it again.
    #[test]
    fn a_cancelled_batch_leaves_the_next_batch_where_it_started() {
        let f = folder(&[3000, 3000, 3000, 3000]);
        let l = f.stats();
        let ahead = f.fs.read_ahead(&ReadAheadOptions::default(), None);
        ahead.open(&l, 0, None).unwrap();
        let batched = ahead.open(&l, 1, None).unwrap();
        let cancelled = CancelToken::new();
        cancelled.cancel();
        let mut buf = [0u8; 16];
        let e = batched.read_at(0, &mut buf, Some(&cancelled)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Cancelled);
        let s = ahead.stats();
        assert_eq!((s.batches, s.files_read), (0, 0));
        assert!(kept(&ahead, &l).is_empty());
        assert_eq!(content(&batched), f.datas[1]);
        assert_eq!(kept(&ahead, &l), [2, 3], "read from where the cancelled batch started");
    }

    /// A batch stops at its byte and file bounds, passes files too large or not readable,
    /// and a file too large is opened alone.
    #[test]
    fn reading_ahead_stops_at_its_bounds() {
        let f = folder(&[1000, 9000, SUBDIR, 1000, 1000, 1000]);
        let l = f.stats();
        let opts = ReadAheadOptions::default().with_file_max(4096).with_batch_bytes(3000).with_batch_files(3);
        let ahead = f.fs.read_ahead(&opts, None);
        ahead.open(&l, 0, None).unwrap();
        assert_eq!(content(&ahead.open(&l, 1, None).unwrap()), f.datas[1], "too large");
        assert!(ahead.open(&l, 2, None).is_err(), "not a file");
        assert_eq!(ahead.stats().batches, 0);
        // 3000 bytes: itself, then 4 and 5 (0 the first, 1 too large, 2 not readable).
        assert_eq!(content(&ahead.open(&l, 3, None).unwrap()), f.datas[3]);
        assert_eq!(kept(&ahead, &l), [4, 5]);
        let opts = opts.with_batch_bytes(1 << 20).with_batch_files(2);
        let ahead = f.fs.read_ahead(&opts, None);
        content(&ahead.open(&l, 5, None).unwrap());
        content(&ahead.open(&l, 4, None).unwrap());
        assert_eq!(kept(&ahead, &l), [0], "two files: itself and one more");
    }

    /// Files opened and read at once: one batch reads the folder, the others wait for it and
    /// find their file kept; no file is read twice.
    #[test]
    fn files_opened_at_once_are_each_read_once() {
        let f = folder(&[2000u64; 16]);
        let l = f.stats();
        let ahead = f.fs.read_ahead(&ReadAheadOptions::default(), None);
        ahead.open(&l, 0, None).unwrap();
        std::thread::scope(|s| {
            for (i, data) in f.datas.iter().enumerate().skip(1) {
                let (ahead, l) = (&ahead, &l);
                s.spawn(move || assert_eq!(&content(&ahead.open(l, i as u64, None).unwrap()), data));
            }
        });
        let st = ahead.stats();
        assert_eq!((st.hits + st.misses, st.batches, st.files_read), (16, 1, 15));
        assert!(kept(&ahead, &l).is_empty());
    }

    /// What is read ahead is read in few merged reads, never past the room left to keep (a
    /// folder opened out of order pushes out nothing read ahead), and what is dropped unread
    /// counted.
    #[test]
    fn a_batch_reads_merged_into_the_room_left_and_dropping_it_is_counted() {
        let f = folder(&[3000; 64]);
        let l = f.stats();
        let ahead = f.fs.read_ahead(&ReadAheadOptions::default().with_kept_bytes(10_000), None);
        ahead.open(&l, 0, None).unwrap();
        let second = ahead.open(&l, 1, None).unwrap();
        let before = f.counting.stats().reads;
        content(&second);
        assert!(f.counting.stats().reads - before <= 2, "{} reads", f.counting.stats().reads - before);
        // 10 000 bytes to keep: three files of 3000 read ahead with the one opened.
        assert_eq!(kept(&ahead, &l), [2, 3, 4]);
        // Out of order with no room left: read with no others, nothing pushed out.
        assert_eq!(content(&ahead.open(&l, 40, None).unwrap()), f.datas[40]);
        assert_eq!(kept(&ahead, &l), [2, 3, 4]);
        // Room freed: the next batch reads into it, from where the last one stopped.
        content(&ahead.open(&l, 2, None).unwrap());
        content(&ahead.open(&l, 50, None).unwrap());
        assert_eq!(kept(&ahead, &l), [3, 4, 5]);
        let s = ahead.stats();
        assert_eq!((s.hits, s.files_read, s.evicted_unread_bytes), (1, 7, 0));
        assert_eq!((s.kept_files, s.kept_bytes), (3, 9000));
        ahead.clear();
        assert_eq!(ahead.stats().evicted_unread_bytes, 9000);
        let batches = ahead.stats().batches;
        assert_eq!(content(&ahead.open(&l, 5, None).unwrap()), f.datas[5]);
        assert_eq!(ahead.stats().batches, batches, "a first opening again");
        assert!(ahead.open(&l, 70, None).is_err());
    }
}
