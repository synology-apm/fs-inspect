//! Walking a directory tree ([`walk`], public as
//! [`FsHandle::walker`](crate::fs::FsHandle::walker)): iterative (an explicit stack, however deep
//! the tree), cycle safe (a directory reached twice is entered once), in one of two [`Order`]s.
//! Every walk of this crate goes through it: [`FsHandle::walker`](crate::fs::FsHandle::walker) (and
//! so the command line's `ls` and `tree`) and [`export`](crate::fs::FsHandle::export).
//!
//! Each entry is handed as its directory's listing with the walk's options gives it (a
//! [`Listed`]): with [`WalkOptions::want`], its node's [`NodeInfo`], with
//! [`WalkOptions::entry_stat`], its [`EntryStat`], read for up to [`WalkOptions::batch`] entries
//! of a directory at a time ([`read_entries`]: a driver reads their records in the order they
//! are on the volume, and only those the options need).
//!
//! A visitor sees each batch whole before its entries ([`Visitor::batch`]): what it reads of
//! them it can read together (an export reads small files' content so).
//!
//! What a walk holds in [`Order::DirsAfter`] is a batch of entries, the names of the directory
//! being listed (to number its repeats, [`Listed::occurrence`]) and the subdirectories waiting:
//! never a whole listing.

use crate::fs::Listed;
use fs_inspect_core::Name;
use fs_inspect_core::WantExt;
use fs_inspect_core::ns::{EntryStat, Found, InfoSink, Namespace, NodeId, NodeInfo, NodeKind, Want};
use fs_inspect_core::{Error, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::ControlFlow;
use std::sync::Arc;

/// Entries of a directory whose records a walk reads together, at most, by default.
pub const BATCH: usize = 4096;

fs_inspect_io::named_enum! {
    /// In what order a walk ([`FsHandle::walker`](crate::fs::FsHandle::walker)) visits a tree.
    pub enum Order ("walk order") {
        /// All of a directory's entries (streamed as it lists them), then each subdirectory
        /// entered, in turn. Holds the subdirectories waiting and the names of the directory
        /// being listed, never a whole listing.
        DirsAfter = 1 => "dirs_after",
        /// Each entry, and a directory entered right after its own entry: what `tree` prints.
        /// Holds the listing of each directory on the way down.
        Preorder = 2 => "preorder",
    }
    default DirsAfter;
}

fs_inspect_io::named_enum! {
    /// What to do when an entry fails: a directory a walk cannot list
    /// ([`WalkOptions::on_error`]), an entry an export cannot write
    /// ([`ExportOptions::on_error`](crate::export::ExportOptions::on_error)).
    pub enum OnError ("error policy") {
        /// Stop at the first error, ending with it.
        Abort = 1 => "abort",
        /// Leave it out and go on: a walk hands the directory again with
        /// [`WalkEntry::failed`](crate::fs::WalkEntry::failed), an export lists the entry in
        /// [`ExportReport::skipped`](crate::export::ExportReport::skipped).
        SkipAndReport = 2 => "skip_and_report",
    }
    default Abort;
}

/// How a walk ([`FsHandle::walker`](crate::fs::FsHandle::walker)) goes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WalkOptions {
    /// Levels of directories to list (`Some(1)`: only the top one); `None`: all.
    pub max_depth: Option<usize>,
    pub order: Order,
    /// Each entry's [`NodeInfo`] read, with these facets ([`Listed::info`]; [`Want::STAT`]:
    /// the stat alone); [`Want::NONE`] (the default): none.
    pub want: Want,
    /// Each entry's [`EntryStat`] too ([`Listed::entry_stat`]), as
    /// [`DirOptions::entry_stat`](crate::fs::DirOptions::entry_stat) reads it; `false` (the
    /// default): none.
    pub entry_stat: bool,
    /// Entries of a directory whose records are read together, at most (4096 by default).
    /// More reads fewer times where a directory lists its entries far from the order of
    /// their records (ext's hashed directories), and holds more.
    pub batch: usize,
    /// A directory that cannot be listed: [`OnError::Abort`] (the default) ends the walk with
    /// its error, [`OnError::SkipAndReport`] hands it again and goes on
    /// ([`FsHandle::walker`](crate::fs::FsHandle::walker)).
    pub on_error: OnError,
}

impl Default for WalkOptions {
    fn default() -> Self {
        WalkOptions {
            max_depth: None,
            order: Order::default(),
            want: Want::NONE,
            entry_stat: false,
            batch: BATCH,
            on_error: OnError::Abort,
        }
    }
}

impl WalkOptions {
    /// As a caller may ask: no file opened with the infos (the crate's own walks only).
    pub(crate) fn public(&self) -> WalkOptions {
        WalkOptions { want: self.want.without(Want::OPEN), ..self.clone() }
    }
}

fs_inspect_core::with_setters! { WalkOptions {
    max_depth / with_max_depth: Option<usize>,
    order / with_order: Order,
    want / with_want: Want,
    entry_stat / with_entry_stat: bool,
    batch / with_batch: usize,
    on_error / with_on_error: OnError,
} }

/// What a [`Visitor`] does after an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step<D> {
    /// Enter this entry, a directory, with `D` as what the visitor keeps of it (its path,
    /// say). Not entered past [`WalkOptions::max_depth`], nor a second time.
    Enter(D),
    /// Go on to the next entry.
    Next,
}

/// One entry a [`walk`] visits.
#[derive(Debug)]
pub struct Visit<'a, D> {
    /// Levels below the top (the top directory's entries: 0).
    pub depth: usize,
    /// What the visitor keeps of the directory holding the entry.
    pub parent: &'a D,
    /// The entry, as its directory's listing with the walk's options gives it.
    pub listed: Listed,
}

/// Whether reading `want` or entry stats may read entries' records (and so holds what the
/// reads share, and reads a batch of entries together).
pub(crate) fn reads_records(want: Want, entry_stat: bool) -> bool {
    want.info().is_some() || entry_stat
}

/// `batch` (one directory's entries, together: each with the copy of its stat its driver gave
/// and its occurrence) as a listing with `want` and `entry_stat` hands it. A node's record is
/// read (all together, [`Namespace::node_infos`]) only for what needs it: [`Want::STAT`] or a
/// facet other than [`Want::LINK`] needs every one; `LINK` alone, those of a symbolic link or
/// an unknown kind; `entry_stat`, those of no copy and cloud files (their presence). A record
/// not read is the error of `node_infos`, also returned.
pub(crate) fn read_entries(
    ns: &Arc<dyn Namespace>,
    want: Want,
    entry_stat: bool,
    batch: Vec<(Found, u32)>,
) -> (Vec<Listed>, Result<()>) {
    let every = want != Want::NONE && want != Want::LINK;
    let needs = |(e, copy): &Found| {
        every
            || (want.contains(Want::LINK) && e.kind.is_none_or(|k| k == NodeKind::Symlink))
            || (entry_stat && (copy.is_none() || e.cloud))
    };
    let read: Vec<usize> = (0..batch.len()).filter(|&i| needs(&batch[i].0)).collect();
    let mut infos: Vec<Option<Result<NodeInfo>>> = batch.iter().map(|_| None).collect();
    let done = if read.is_empty() {
        Ok(())
    } else {
        // The stat alone when only entry stats need the records.
        let facets = want.info().unwrap_or(Want::NONE);
        let nodes: Vec<NodeId> = read.iter().map(|&i| batch[i].0.0.node).collect();
        ns.clone().node_infos(
            &nodes,
            facets,
            &mut InfoSink::new(&mut |at, r| {
                if let Some(slot) = read.get(at).and_then(|&i| infos.get_mut(i)) {
                    *slot = Some(r);
                }
                ControlFlow::Continue(())
            }),
        )
    };
    for &i in &read {
        if infos[i].is_none() {
            let err = match &done {
                Err(err) => err.clone(),
                Ok(()) => Error::corrupt(format!("node {} not read with its directory's others", batch[i].0.0.node)),
            };
            infos[i] = Some(Err(err));
        }
    }
    let listed = batch
        .into_iter()
        .zip(infos)
        .map(|(((entry, copy), occurrence), info)| {
            let stat = entry_stat.then(|| match (&info, copy) {
                (Some(Ok(i)), _) => Ok(EntryStat::from(&i.stat)),
                (_, Some(c)) if !entry.cloud => Ok(c),
                (Some(Err(err)), _) => Err(err.clone()),
                (None, _) => Err(Error::corrupt(format!("node {} not read", entry.node))),
            });
            Listed { entry, info: if want == Want::NONE { None } else { info }, entry_stat: stat, occurrence }
        })
        .collect();
    (listed, done)
}

/// The occurrences of the names of one directory's entries, counted as they come
/// ([`Listed::occurrence`]).
#[derive(Debug, Default)]
pub(crate) struct Occurrences(HashMap<Name, u32>);

impl Occurrences {
    /// The occurrence of the next entry named `name`.
    pub(crate) fn next(&mut self, name: &Name) -> u32 {
        let n = self.0.entry(name.clone()).or_insert(0);
        *n = n.saturating_add(1);
        *n
    }
}

/// What a [`walk`] hands its entries to. `D` is what the visitor keeps of each directory it
/// enters, handed back with that directory's entries.
pub trait Visitor<D> {
    fn entry(&mut self, visit: Visit<'_, D>) -> Result<Step<D>>;

    /// The entries about to be visited, in order, before the first of them: up to
    /// [`WalkOptions::batch`] of a directory when records are read for them, else one.
    /// Nothing by default.
    fn batch(&mut self, entries: &[Listed]) {
        let _ = entries;
    }

    /// About to list the directory kept as `dir`, an entry the visitor entered (not the top):
    /// `false` leaves it out. Called when its listing starts, which in [`Order::DirsAfter`] is
    /// after its directory's whole listing. Yes by default.
    fn entering(&mut self, dir: &D) -> Result<bool> {
        let _ = dir;
        Ok(true)
    }

    /// Listing the directory kept as `dir` failed with `error` (after the entries it gave
    /// before): an error ends the walk with it (the default), `Ok` goes on with the rest.
    fn dir_failed(&mut self, dir: &D, error: Error) -> Result<()> {
        let _ = dir;
        Err(error)
    }
}

impl<D, F: FnMut(Visit<'_, D>) -> Result<Step<D>>> Visitor<D> for F {
    fn entry(&mut self, visit: Visit<'_, D>) -> Result<Step<D>> {
        self(visit)
    }
}

/// Walk the tree under directory `top` (kept as `data`), handing every entry to `v`.
pub fn walk<D>(
    ns: &Arc<dyn Namespace>,
    top: NodeId,
    data: D,
    opts: &WalkOptions,
    v: &mut dyn Visitor<D>,
) -> Result<()> {
    if opts.max_depth == Some(0) {
        return Ok(());
    }
    // Batches of infos may read the same structures again: the driver keeps what it read for
    // the walk.
    let _hold = reads_records(opts.want, opts.entry_stat).then(|| ns.hold());
    let mut w = Walker { ns, opts, seen: HashSet::from([top]), v };
    match opts.order {
        Order::DirsAfter => w.dirs_after(top, data),
        Order::Preorder => w.preorder(top, data),
    }
}

struct Walker<'a, D> {
    ns: &'a Arc<dyn Namespace>,
    opts: &'a WalkOptions,
    /// Directories entered.
    seen: HashSet<NodeId>,
    v: &'a mut dyn Visitor<D>,
}

impl<D> Walker<'_, D> {
    /// Entries visited together: [`WalkOptions::batch`] when records are read for them, else
    /// one (the visitor sees each as the directory lists it).
    fn batch(&self) -> usize {
        if reads_records(self.opts.want, self.opts.entry_stat) { self.opts.batch.max(1) } else { 1 }
    }

    /// Whether a directory found at `depth` (as `node`) is to be entered.
    fn enters(&mut self, depth: usize, node: NodeId) -> bool {
        self.opts.max_depth.is_none_or(|m| depth + 1 < m) && self.seen.insert(node)
    }

    /// `batch` (entries of one directory, with their copies and occurrences) as listed.
    fn listed(&self, batch: Vec<(Found, u32)>) -> Vec<Listed> {
        read_entries(self.ns, self.opts.want, self.opts.entry_stat, batch).0
    }

    /// Visit `entries` (of the directory kept as `data`, at `depth`), read together; the
    /// subdirectories to enter into `subdirs`.
    fn visit(
        &mut self,
        depth: usize,
        data: &D,
        entries: Vec<(Found, u32)>,
        subdirs: &mut VecDeque<(NodeId, D)>,
    ) -> Result<()> {
        let batch = self.listed(entries);
        self.v.batch(&batch);
        for listed in batch {
            let node = listed.entry.node;
            match self.v.entry(Visit { depth, parent: data, listed })? {
                Step::Enter(d) => {
                    if self.enters(depth, node) {
                        subdirs.push_back((node, d));
                    }
                }
                Step::Next => {}
            }
        }
        Ok(())
    }

    fn dirs_after(&mut self, top: NodeId, data: D) -> Result<()> {
        let batch = self.batch();
        // Each level's subdirectories still to walk.
        let mut stack: Vec<VecDeque<(NodeId, D)>> = vec![VecDeque::from([(top, data)])];
        while let Some(level) = stack.last_mut() {
            let Some((dir, data)) = level.pop_front() else {
                stack.pop();
                continue;
            };
            let depth = stack.len() - 1;
            if depth > 0 && !self.v.entering(&data)? {
                continue;
            }
            let mut subdirs = VecDeque::new();
            let mut pending = Vec::new();
            let mut occurrences = Occurrences::default();
            let mut ended: Option<Error> = None;
            let ns = self.ns.clone();
            let listed = ns.read_dir(dir, &mut |e, copy| {
                let occurrence = occurrences.next(&e.name);
                pending.push(((e, copy), occurrence));
                if pending.len() < batch {
                    return ControlFlow::Continue(());
                }
                match self.visit(depth, &data, std::mem::take(&mut pending), &mut subdirs) {
                    Ok(()) => ControlFlow::Continue(()),
                    Err(e) => {
                        ended = Some(e);
                        ControlFlow::Break(())
                    }
                }
            });
            if let Some(e) = ended {
                return Err(e);
            }
            self.visit(depth, &data, pending, &mut subdirs)?;
            if let Err(e) = listed {
                self.v.dir_failed(&data, e)?;
            }
            if !subdirs.is_empty() {
                stack.push(subdirs);
            }
        }
        Ok(())
    }

    fn preorder(&mut self, top: NodeId, data: D) -> Result<()> {
        // Each directory on the way down: what it is kept as, its entries still to visit, and
        // those read, waiting.
        let mut stack: Vec<Frame<D>> = Vec::new();
        self.push_listing(&mut stack, top, data)?;
        while let Some(depth) = stack.len().checked_sub(1) {
            let frame = &mut stack[depth];
            if frame.ready.is_empty() {
                let n = frame.entries.len().min(self.batch());
                if n == 0 {
                    stack.pop();
                    continue;
                }
                let next: Vec<(Found, u32)> = frame.entries.drain(..n).collect();
                stack[depth].ready = self.listed(next).into();
                self.v.batch(stack[depth].ready.make_contiguous());
            }
            let frame = &mut stack[depth];
            let Some(listed) = frame.ready.pop_front() else { continue };
            let node = listed.entry.node;
            match self.v.entry(Visit { depth, parent: &frame.data, listed })? {
                Step::Enter(d) if self.enters(depth, node) => {
                    if self.v.entering(&d)? {
                        self.push_listing(&mut stack, node, d)?;
                    }
                }
                Step::Enter(_) | Step::Next => {}
            }
        }
        Ok(())
    }

    fn push_listing(&mut self, stack: &mut Vec<Frame<D>>, dir: NodeId, data: D) -> Result<()> {
        let mut entries = VecDeque::new();
        let mut occurrences = Occurrences::default();
        if let Err(e) = self.ns.read_dir(dir, &mut |e, copy| {
            let occurrence = occurrences.next(&e.name);
            entries.push_back(((e, copy), occurrence));
            ControlFlow::Continue(())
        }) {
            self.v.dir_failed(&data, e)?;
        }
        stack.push(Frame { data, entries, ready: VecDeque::new() });
        Ok(())
    }
}

/// A directory of a [`Order::Preorder`] walk.
struct Frame<D> {
    data: D,
    /// Its entries not read yet, with their copies and occurrences.
    entries: VecDeque<(Found, u32)>,
    /// Its entries read, to visit.
    ready: VecDeque<Listed>,
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::testns::MemNs;
    use fs_inspect_core::ns::NodeKind;

    /// The nodes whose infos were read, in order.
    type Reads = Arc<std::sync::Mutex<Vec<u64>>>;

    /// A directory (node 1) of: 2, a file its directory keeps a stat of (size 99, the record
    /// says 3); 3, the same but a cloud file; 4, a symbolic link with a copy; 5, a file with no
    /// copy; 6, an entry of no kind its directory records, with a copy.
    fn copies() -> (Arc<dyn Namespace>, Reads, Vec<(Found, u32)>) {
        let mut m = MemNs::new();
        m.file(1, "copy", 2, b"abc").file(1, "cloud", 3, b"abc").file(1, "link", 4, b"").file(1, "plain", 5, b"abc");
        m.file(1, "unknown", 6, b"abc");
        m.node(2).dir_size = Some(99);
        m.node(3).dir_size = Some(99);
        m.node(3).cloud = true;
        m.node(4).kind = Some(NodeKind::Symlink);
        m.node(4).dir_size = Some(0);
        m.node(6).kind = None;
        m.node(6).dir_size = Some(99);
        let read = m.infos_read.clone();
        let ns: Arc<dyn Namespace> = Arc::new(m);
        let mut entries = Vec::new();
        ns.read_dir(NodeId::new(0, 1), &mut |e, copy| {
            entries.push(((e, copy), 1));
            ControlFlow::Continue(())
        })
        .unwrap();
        (ns, read, entries)
    }

    fn read_with(want: Want, entry_stat: bool) -> (Vec<u64>, Vec<Listed>) {
        let (ns, read, entries) = copies();
        let (listed, done) = read_entries(&ns, want, entry_stat, entries);
        done.unwrap();
        let read = read.lock().unwrap().clone();
        (read, listed)
    }

    fn size(l: &Listed) -> u64 {
        l.entry_stat.as_ref().unwrap().as_ref().unwrap().size
    }

    #[test]
    fn entry_stats_come_from_the_copies_but_for_cloud_files_and_entries_without() {
        let (read, listed) = read_with(Want::NONE, true);
        assert_eq!(read, [3, 5]);
        assert_eq!(listed.iter().map(size).collect::<Vec<_>>(), [99, 3, 0, 3, 99]);
        assert!(listed.iter().all(|l| l.info.is_none()), "no info was asked");
    }

    #[test]
    fn link_alone_reads_links_and_entries_of_no_kind() {
        let (read, listed) = read_with(Want::LINK, false);
        assert_eq!(read, [4, 6]);
        let infos: Vec<bool> = listed.iter().map(|l| l.info.is_some()).collect();
        assert_eq!(infos, [false, false, true, false, true]);
        assert!(listed.iter().all(|l| l.entry_stat.is_none()));
    }

    #[test]
    fn entry_stat_and_link_read_the_union() {
        let (read, listed) = read_with(Want::LINK, true);
        assert_eq!(read, [3, 4, 5, 6]);
        // Read for its link, an entry's stat is its record's.
        assert_eq!(listed.iter().map(size).collect::<Vec<_>>(), [99, 3, 0, 3, 3]);
    }

    #[test]
    fn stat_reads_every_record() {
        let (read, listed) = read_with(Want::STAT, true);
        assert_eq!(read, [2, 3, 4, 5, 6]);
        assert_eq!(listed.iter().map(size).collect::<Vec<_>>(), [3, 3, 0, 3, 3]);
        assert!(listed.iter().all(|l| l.info.is_some()));
    }

    #[test]
    fn nothing_asked_reads_nothing() {
        let (read, listed) = read_with(Want::NONE, false);
        assert!(read.is_empty());
        assert!(listed.iter().all(|l| l.info.is_none() && l.entry_stat.is_none()));
    }

    /// /a/{x, b/{y}}, /c, with b also linking back to a (a cycle).
    fn tree() -> Arc<dyn Namespace> {
        let mut ns = MemNs::new();
        ns.dir(1, "a", 2).file(2, "x", 3, b"x").dir(2, "b", 4).file(4, "y", 5, b"y").link(4, "up", 2);
        ns.file(1, "c", 6, b"c");
        Arc::new(ns)
    }

    /// Every path the walk visits, entering every directory.
    fn paths(ns: &Arc<dyn Namespace>, opts: &WalkOptions) -> Vec<String> {
        let mut got = Vec::new();
        walk(ns, NodeId::new(0, 1), String::new(), opts, &mut |v: Visit<'_, String>| {
            let path = format!("{}/{}", v.parent, v.listed.entry.name.escape());
            got.push(path.clone());
            Ok(if v.listed.entry.kind == Some(NodeKind::Dir) { Step::Enter(path) } else { Step::Next })
        })
        .unwrap();
        got
    }

    #[test]
    fn dirs_after_lists_a_directory_whole_before_entering_its_subdirectories() {
        let got = paths(&tree(), &WalkOptions::default());
        assert_eq!(got, ["/a", "/c", "/a/x", "/a/b", "/a/b/y", "/a/b/up"]);
    }

    #[test]
    fn preorder_enters_a_directory_right_after_its_entry() {
        let got = paths(&tree(), &WalkOptions::default().with_order(Order::Preorder));
        assert_eq!(got, ["/a", "/a/x", "/a/b", "/a/b/y", "/a/b/up", "/c"]);
    }

    #[test]
    fn infos_change_nothing_of_the_order() {
        for order in [Order::DirsAfter, Order::Preorder] {
            let opts = WalkOptions::default().with_order(order);
            assert_eq!(paths(&tree(), &opts.clone().with_want(Want::ALL)), paths(&tree(), &opts));
        }
    }

    #[test]
    fn each_entry_comes_with_its_info() {
        // More entries than a batch, so infos are read a batch at a time.
        let mut ns = MemNs::new();
        for i in 0..(BATCH as u64 * 2 + 3) {
            ns.file(1, &format!("f{i}"), 10 + i, &vec![0; i as usize]);
        }
        let ns: Arc<dyn Namespace> = Arc::new(ns);
        for order in [Order::DirsAfter, Order::Preorder] {
            let opts = WalkOptions::default().with_order(order).with_want(Want::STAT);
            let mut n = 0;
            walk(&ns, NodeId::new(0, 1), (), &opts, &mut |v: Visit<'_, ()>| {
                let st = v.listed.info.unwrap().unwrap().stat;
                assert_eq!((st.node, st.size), (v.listed.entry.node, v.listed.entry.node.id - 10));
                n += 1;
                Ok(Step::Next)
            })
            .unwrap();
            assert_eq!(n, BATCH * 2 + 3, "{order:?}");
        }
    }

    #[test]
    fn a_visitor_sees_each_batch_before_its_entries() {
        /// Entries announced by `batch` and not visited yet; and the batches' sizes.
        #[derive(Default)]
        struct V(std::collections::VecDeque<NodeId>, Vec<usize>);
        impl Visitor<()> for V {
            fn entry(&mut self, v: Visit<'_, ()>) -> Result<Step<()>> {
                assert_eq!(self.0.pop_front(), Some(v.listed.entry.node));
                Ok(if v.listed.entry.kind == Some(NodeKind::Dir) { Step::Enter(()) } else { Step::Next })
            }
            fn batch(&mut self, entries: &[Listed]) {
                assert!(self.0.is_empty(), "a batch before the last one's entries");
                assert!(entries.iter().all(|l| l.info.as_ref().unwrap().as_ref().unwrap().stat.node == l.entry.node));
                self.0.extend(entries.iter().map(|l| l.entry.node));
                self.1.push(entries.len());
            }
        }
        let mut ns = MemNs::new();
        ns.dir(1, "d", 2);
        for i in 0..(BATCH as u64 + 5) {
            ns.file(2, &format!("f{i}"), 10 + i, b"x");
        }
        let ns: Arc<dyn Namespace> = Arc::new(ns);
        for order in [Order::DirsAfter, Order::Preorder] {
            let mut v = V::default();
            let opts = WalkOptions::default().with_order(order).with_want(Want::STAT);
            walk(&ns, NodeId::new(0, 1), (), &opts, &mut v).unwrap();
            assert_eq!(v.1, [1, BATCH, 5], "{order:?}");
        }
    }

    #[test]
    fn a_directory_linked_to_itself_ends() {
        let mut ns = MemNs::new();
        ns.dir(1, "d", 2).link(2, "self", 2).link(2, "root", 1);
        let ns: Arc<dyn Namespace> = Arc::new(ns);
        for order in [Order::DirsAfter, Order::Preorder] {
            let got = paths(&ns, &WalkOptions::default().with_order(order));
            assert_eq!(got, ["/d", "/d/self", "/d/root"], "{order:?}");
        }
    }

    #[test]
    fn max_depth_bounds_the_levels_listed() {
        let ns = tree();
        assert_eq!(paths(&ns, &WalkOptions::default().with_max_depth(Some(1))), ["/a", "/c"]);
        assert_eq!(paths(&ns, &WalkOptions::default().with_max_depth(Some(2))), ["/a", "/c", "/a/x", "/a/b"]);
        assert!(paths(&ns, &WalkOptions::default().with_max_depth(Some(0))).is_empty());
    }

    #[test]
    fn an_error_of_the_visitor_ends_the_walk_at_once() {
        for want in [Want::NONE, Want::STAT] {
            for order in [Order::DirsAfter, Order::Preorder] {
                let mut n = 0;
                let opts = WalkOptions::default().with_order(order).with_want(want);
                walk(&tree(), NodeId::new(0, 1), (), &opts, &mut |_: Visit<'_, ()>| {
                    n += 1;
                    if n == 2 { Err(Error::cancelled()) } else { Ok(Step::Enter(())) }
                })
                .unwrap_err();
                assert_eq!(n, 2, "{order:?} {want:?}");
            }
        }
    }

    #[test]
    fn a_directory_that_cannot_be_listed_goes_to_the_visitor() {
        struct V(Vec<String>);
        impl Visitor<u64> for V {
            fn entry(&mut self, v: Visit<'_, u64>) -> Result<Step<u64>> {
                Ok(Step::Enter(v.listed.entry.node.id))
            }
            fn dir_failed(&mut self, dir: &u64, e: Error) -> Result<()> {
                self.0.push(format!("{dir}: {}", e.kind()));
                Ok(())
            }
        }
        // A file named as if it were a directory: listing it fails.
        let mut ns = MemNs::new();
        ns.file(1, "f", 2, b"").dir(1, "d", 3).file(3, "g", 4, b"");
        let ns: Arc<dyn Namespace> = Arc::new(ns);
        let mut v = V(Vec::new());
        walk(&ns, NodeId::new(0, 1), 1, &WalkOptions::default(), &mut v).unwrap();
        assert_eq!(v.0, ["2: invalid_argument", "4: invalid_argument"]);
        // By default the failure ends the walk.
        let err =
            walk(&ns, NodeId::new(0, 1), (), &WalkOptions::default(), &mut |_: Visit<'_, ()>| Ok(Step::Enter(())));
        assert!(err.is_err());
    }
}
