//! A file system's files opened with their directory's small files read ahead: once a second
//! file of a directory is opened, the first read of a small one reads the directory's small
//! files together in volume order, and they are kept until opened.

use super::dir::listing_ref;
use super::reader::FsInspectFile;
use super::*;
use fs_inspect::fs::{ReadAhead, ReadAheadOptions};

/// How small files are read ahead (`fs_inspect_fs_read_ahead_new`); a zero field is its default.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FsInspectReadAheadOptions {
    /// `sizeof` this struct in the caller's header (set it before the call).
    pub struct_size: usize,
    /// The largest file read ahead, in bytes (default 256 KiB).
    pub file_max: u64,
    /// Files read together at most (default 256).
    pub batch_files: u64,
    /// Bytes read together at most (default 8 MiB).
    pub batch_bytes: u64,
    /// Bytes of files read ahead kept until opened (default 64 MiB), within the process's
    /// cache budget (`fs_inspect_set_cache_budget`).
    pub kept_bytes: u64,
    /// Handed to the source's `read_at` and `read_batch` with each read of the files' bytes
    /// (NULL: none), by every file handle `fs_inspect_read_ahead_open` gives; the caller keeps
    /// what it points to alive until the read-ahead and those handles are freed.
    pub read_context: *mut std::ffi::c_void,
}

crate::sized_struct!(FsInspectReadAheadOptions, kept_bytes);

/// An entry of a directory as a read-ahead sees it (`fs_inspect_listing_siblings_read`), in its
/// listing's order (the order the entries are on the volume).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FsInspectSibling {
    /// The entry's node.
    pub node: FsInspectNode,
    /// The size of its main stream.
    pub size: u64,
    /// A regular file listed with its stat or entry stat, whose content reads as it is
    /// (`FS_INSPECT_PRESENCE_NORMAL`).
    pub readable: bool,
    /// Set to 0.
    pub reserved: [u8; 7],
}

/// What a read-ahead did so far (`fs_inspect_read_ahead_get_stats`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct FsInspectReadAheadStats {
    /// `sizeof` this struct in the caller's header (set it before the call).
    pub struct_size: usize,
    /// Openings that found their file kept, read ahead by an earlier batch.
    pub hits: u64,
    /// The other openings: left to a batch, or not read ahead.
    pub misses: u64,
    /// Batches read.
    pub batches: u64,
    /// Files the batches read.
    pub files_read: u64,
    /// Bytes the batches read.
    pub bytes_read: u64,
    /// Bytes read ahead and dropped before their file was opened.
    pub evicted_unread_bytes: u64,
    /// Files read ahead kept now.
    pub kept_files: u64,
    /// Their bytes.
    pub kept_bytes: u64,
}

crate::sized_struct!(FsInspectReadAheadStats, kept_bytes);

/// Opaque handle: a file system's files opened with their directory's small files read ahead.
/// Thread-safe.
#[derive(Debug)]
pub struct FsInspectReadAhead {
    ahead: ReadAhead,
}

/// Open `fs`'s files with their directory's small files read ahead
/// (`fs_inspect_read_ahead_open`), as `opts` say (NULL: the defaults). Nothing is read here.
/// `cancel` (NULL: none) is the handle's token. Each later call on the handle is cancelled by the
/// handle's token or by its own, whichever is cancelled first. Free `*out` with
/// `fs_inspect_read_ahead_free`; it may outlive `fs`.
#[unsafe(no_mangle)]
pub extern "C" fn fs_inspect_fs_read_ahead_new(
    fs: *const FsInspectFs,
    opts: *const FsInspectReadAheadOptions,
    out: *mut *mut FsInspectReadAhead,
    cancel: *const FsInspectCancel,
) -> FsInspectStatus {
    guard(|| {
        let f = fs_ref(fs)?;
        let o = if opts.is_null() { FsInspectReadAheadOptions::default() } else { read_sized(opts, "opts")? };
        let mut ro = ReadAheadOptions::default();
        if o.file_max != 0 {
            ro = ro.with_file_max(o.file_max);
        }
        if o.batch_files != 0 {
            ro = ro.with_batch_files(usize::try_from(o.batch_files).unwrap_or(usize::MAX));
        }
        if o.batch_bytes != 0 {
            ro = ro.with_batch_bytes(o.batch_bytes);
        }
        if o.kept_bytes != 0 {
            ro = ro.with_kept_bytes(o.kept_bytes);
        }
        ro = ro.with_read_context(crate::source::read_context(o.read_context));
        boxed(out, FsInspectReadAhead { ahead: f.fs.read_ahead(&ro, crate::cancel::token(cancel).as_ref()) })
    })
}

/// Free a read-ahead and what it keeps (NULL allowed).
#[unsafe(no_mangle)]
pub extern "C" fn fs_inspect_read_ahead_free(ra: *mut FsInspectReadAhead) {
    free(ra);
}

/// Open entry `index` of `listing`, a file the caller is opening, as `*out`: a handle of its
/// main stream whose reads hand the read-ahead's `read_context` to the source. `listing` is a
/// whole directory listed with its stats or entry stats (`FS_INSPECT_DIR_FLAG_STAT`,
/// `_ENTRY_STAT`, `fs_inspect_dir_collect`); without them nothing is read ahead.
///
/// A file a batch already read comes with the bytes and metadata that batch read; the
/// read-ahead gives up its copy. A small file that is not the first of its directory to be
/// opened comes with its metadata (its listing's, or read from its record when the listing
/// holds only entry stats), its bytes read with the next batch of the directory's small files
/// by the handle's first read (the batch's other files are kept for their opening): only that
/// read blocks on the batch's reads. A handle made by `fs_inspect_file_with_read_context`
/// starts no batch: it takes only bytes a batch already read. Any other file is opened as `fs_inspect_fs_open` opens it, which reads its record
/// here.
///
/// An `index` past the entries is `FS_INSPECT_E_NOT_FOUND`; a node that is not a regular file
/// is as `fs_inspect_fs_open` reports it. A cancel of the read-ahead's token or of `cancel` is
/// `FS_INSPECT_E_CANCELLED`; `*out` reads under both. Free `*out` with `fs_inspect_file_free`;
/// it may outlive `ra`.
#[unsafe(no_mangle)]
pub extern "C" fn fs_inspect_read_ahead_open(
    ra: *const FsInspectReadAhead,
    listing: *const FsInspectListing,
    index: usize,
    out: *mut *mut FsInspectFile,
    cancel: *const FsInspectCancel,
) -> FsInspectStatus {
    guard(|| {
        let a = handle(ra, "read_ahead")?;
        let l = listing_ref(listing)?;
        out_arg(out, "out")?;
        entry_index(l, index)?;
        let file = crate::cancel::under(cancel, |c| a.ahead.open(&l.listing, index as u64, c))?;
        boxed(out, FsInspectFile { file })
    })
}

/// `index` checked against the entries of `l`: past them `FS_INSPECT_E_NOT_FOUND`.
fn entry_index(l: &FsInspectListing, index: usize) -> FfiResult {
    let len = l.listing.len();
    if index >= len { Err(not_found("entry", index, len)) } else { Ok(()) }
}

/// Whether `ra` keeps `node`'s content now, read ahead and not yet opened.
#[unsafe(no_mangle)]
pub extern "C" fn fs_inspect_read_ahead_is_kept(
    ra: *const FsInspectReadAhead,
    node: FsInspectNode,
    out: *mut bool,
) -> FsInspectStatus {
    guard(|| put(out, "out", handle(ra, "read_ahead")?.ahead.is_kept(node.into())))
}

/// What `ra` did so far.
#[unsafe(no_mangle)]
pub extern "C" fn fs_inspect_read_ahead_get_stats(
    ra: *const FsInspectReadAhead,
    out: *mut FsInspectReadAheadStats,
) -> FsInspectStatus {
    guard(|| {
        let s = handle(ra, "read_ahead")?.ahead.stats();
        let c = FsInspectReadAheadStats {
            struct_size: size_of::<FsInspectReadAheadStats>(),
            hits: s.hits,
            misses: s.misses,
            batches: s.batches,
            files_read: s.files_read,
            bytes_read: s.bytes_read,
            evicted_unread_bytes: s.evicted_unread_bytes,
            kept_files: s.kept_files,
            kept_bytes: s.kept_bytes,
        };
        put_sized(out, "out", c)
    })
}

/// Let go of how directory `dir` is being opened: its next opening is a first one again. Its
/// files kept stay until opened or dropped.
#[unsafe(no_mangle)]
pub extern "C" fn fs_inspect_read_ahead_forget(ra: *const FsInspectReadAhead, dir: FsInspectNode) -> FsInspectStatus {
    guard(|| {
        handle(ra, "read_ahead")?.ahead.forget(dir.into());
        Ok(())
    })
}

/// Let go of every directory and drop every file kept.
#[unsafe(no_mangle)]
pub extern "C" fn fs_inspect_read_ahead_clear(ra: *const FsInspectReadAhead) -> FsInspectStatus {
    guard(|| {
        handle(ra, "read_ahead")?.ahead.clear();
        Ok(())
    })
}
