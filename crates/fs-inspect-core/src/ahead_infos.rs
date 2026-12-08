//! The infos of many nodes with the metadata blocks they read read ahead together.
//!
//! A driver whose node infos read blocks of a shared structure (tree leaves, dnode blocks,
//! inode table blocks, MFT records) tells [`node_infos_ahead`] which blocks each node needs,
//! how to read several together into a batch, and how to take a node's info from that batch
//! ([`InfosAhead`]). The order, the batches and their budget, the fallback and the cancel rule
//! are here, once.

use crate::error::{Error, Result};
use crate::ns::{InfoSink, Namespace, NodeId, NodeInfo, RootId, Want, node_info_opened};
use std::collections::HashSet;
use std::hash::Hash;
use std::ops::ControlFlow;
use std::sync::Arc;

/// The most bytes of blocks one batch holds (4096 blocks of 4 KiB). A batch takes at least one
/// node, whatever its blocks weigh, and every node that needs no block it lacks.
pub const AHEAD_BYTES: u64 = 16 << 20;

/// The blocks one node's info reads, each with its size in bytes ([`InfosAhead::blocks`]).
pub type Needs<B> = Vec<(B, u64)>;

/// What a driver tells [`node_infos_ahead`] to read the infos of many nodes, their metadata
/// blocks read together a batch at a time. Sealed, and implemented by a driver's own private
/// type over its file system ([`ns`](Self::ns)), so none of this is callable on the public
/// file system types.
pub trait InfosAhead: crate::sealed::Ahead {
    /// The file system whose nodes are read.
    type Ns: Namespace;
    /// What reads one root's nodes (a tree root, a reader and its cache).
    type Root<'a>
    where
        Self: 'a;
    /// A metadata block, as [`read`](Self::read) takes it.
    type Block: Clone + Eq + Hash;
    /// What one read of blocks holds until its nodes' infos are taken from it.
    type Batch<'a>
    where
        Self: 'a;

    /// The file system.
    fn ns(&self) -> &Arc<Self::Ns>;

    /// Where node id `id` sorts among its root's: its record's place on the volume. The
    /// default is the id itself.
    fn order(&self, id: u64) -> u64 {
        id
    }

    /// Opens root `root` for reading its nodes' infos.
    fn root(&self, root: RootId) -> Result<Self::Root<'_>>;

    /// For each of `ids` (one root's, in [`order`](Self::order)), every block its info reads,
    /// each with its size in bytes: one entry per id, empty for one with nothing to read ahead
    /// (its info reads what it needs, and meets its error, itself). A length that is not one
    /// per id fails the call.
    fn blocks(&self, root: &Self::Root<'_>, ids: &[u64], want: Want) -> Result<Vec<Needs<Self::Block>>>;

    /// Reads `blocks` together into a batch that owns them; a block the driver already holds
    /// is taken, not read. A block that does not read is left out: the info that needs it
    /// reads it alone and meets its error.
    fn read<'a>(&'a self, root: &Self::Root<'a>, blocks: &[Self::Block]) -> Result<Self::Batch<'a>>;

    /// Node `node`'s info from `batch` (what it lacks read alone), readers opened as `want`
    /// says ([`Want::OPEN`](crate::WantExt::OPEN)).
    fn info(&self, root: &Self::Root<'_>, batch: &Self::Batch<'_>, node: NodeId, want: Want) -> Result<NodeInfo>;
}

/// [`Namespace::node_infos`] through [`InfosAhead`]: the nodes by root, in record order; each
/// root's planned at once (a plan names blocks, not whether they are held, so it does not go
/// stale), then read a batch of at most [`AHEAD_BYTES`] at a time, each batch's infos taken
/// from it. A root that does not open, or a batch that does not read, leaves its
/// nodes to [`node_info_opened`]; a plan that fails leaves each node to read its own blocks. A
/// cancel from any step ends the call.
pub fn node_infos_ahead<A: InfosAhead>(ahead: &A, nodes: &[NodeId], want: Want, sink: &mut InfoSink<'_>) -> Result<()> {
    let mut order: Vec<usize> = (0..nodes.len()).collect();
    order.sort_by_key(|&i| (nodes[i].root, ahead.order(nodes[i].id), nodes[i].id));
    for run in order.chunk_by(|&a, &b| nodes[a].root == nodes[b].root) {
        let flow = match ahead.root(nodes[run[0]].root) {
            Ok(root) => batches(ahead, &root, nodes, run, want, sink)?,
            Err(e) if e.is_cancelled() => return Err(e),
            Err(_) => alone(ahead.ns(), nodes, run, want, sink)?,
        };
        if flow.is_break() {
            break;
        }
    }
    Ok(())
}

/// The infos of `run` (indices into `nodes`, one root's, in record order), a batch at a time.
fn batches<'a, A: InfosAhead>(
    ahead: &'a A,
    root: &A::Root<'a>,
    nodes: &[NodeId],
    run: &[usize],
    want: Want,
    sink: &mut InfoSink<'_>,
) -> Result<ControlFlow<()>> {
    let ids: Vec<u64> = run.iter().map(|&i| nodes[i].id).collect();
    let needs = match ahead.blocks(root, &ids, want) {
        Ok(needs) if needs.len() == ids.len() => needs,
        Ok(needs) => {
            return Err(Error::corrupt(format!(
                "internal error: the blocks of {} nodes planned as {}",
                ids.len(),
                needs.len()
            )));
        }
        Err(e) if e.is_cancelled() => return Err(e),
        Err(_) => vec![Vec::new(); ids.len()],
    };
    let mut from = 0;
    while from < run.len() {
        let (mut blocks, mut seen, mut bytes, mut to) = (Vec::new(), HashSet::new(), 0u64, from);
        while let Some(need) = needs.get(to) {
            let mut fresh = HashSet::new();
            let more = need
                .iter()
                .filter(|(b, _)| !seen.contains(b) && fresh.insert(b))
                .fold(0u64, |sum, (_, size)| sum.saturating_add(*size));
            if to > from && more > 0 && bytes.saturating_add(more) > AHEAD_BYTES {
                break;
            }
            for (b, _) in need {
                if seen.insert(b.clone()) {
                    blocks.push(b.clone());
                }
            }
            bytes = bytes.saturating_add(more);
            to += 1;
        }
        let batch = &run[from..to];
        let flow = match ahead.read(root, &blocks) {
            Ok(read) => {
                let mut flow = ControlFlow::Continue(());
                for &i in batch {
                    flow = sink.give(i, ahead.info(root, &read, nodes[i], want))?;
                    if flow.is_break() {
                        break;
                    }
                }
                flow
            }
            Err(e) if e.is_cancelled() => return Err(e),
            Err(_) => alone(ahead.ns(), nodes, batch, want, sink)?,
        };
        if flow.is_break() {
            return Ok(flow);
        }
        from = to;
    }
    Ok(ControlFlow::Continue(()))
}

/// The infos of `run` (indices into `nodes`), each read alone.
fn alone<N: Namespace>(
    ns: &Arc<N>,
    nodes: &[NodeId],
    run: &[usize],
    want: Want,
    sink: &mut InfoSink<'_>,
) -> Result<ControlFlow<()>> {
    for &i in run {
        if sink.give(i, node_info_opened(ns, nodes[i], want))?.is_break() {
            return Ok(ControlFlow::Break(()));
        }
    }
    Ok(ControlFlow::Continue(()))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::name::Name;
    use crate::ns::{DirEntry, EntryStat, Found, NodeInfoExt, NodeKind, RootInfo, Stat, StatExt, StreamId};
    use crate::read::FileReader;
    use std::sync::Mutex;

    /// Half the budget: two blocks fill a batch.
    const HALF: u64 = AHEAD_BYTES / 2;

    /// Node `id` of a root needs blocks `id / 10` and, for an id ending in 9, `id / 10 + 1`,
    /// each of `size` bytes; root 7 does not open, id 666 has no blocks. `fail` names the step
    /// that fails (`short`: a plan one entry short; `reader`: node 15's reader fails).
    struct Fake {
        log: Mutex<Vec<String>>,
        fail: Option<(&'static str, Error)>,
        size: u64,
    }

    impl Fake {
        fn with(size: u64, fail: Option<(&'static str, Error)>) -> Arc<Fake> {
            Arc::new(Fake { log: Mutex::new(Vec::new()), fail, size })
        }

        fn fail(&self, at: &str) -> Result<()> {
            match &self.fail {
                Some((what, e)) if *what == at => Err(e.clone()),
                _ => Ok(()),
            }
        }

        fn push(&self, line: String) {
            self.log.lock().unwrap().push(line);
        }

        fn log(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
    }

    impl crate::sealed::Ns for Fake {}

    /// [`Fake`]'s read-ahead.
    struct Ahead(Arc<Fake>);

    impl crate::sealed::Ahead for Ahead {}

    impl Namespace for Fake {
        fn roots(&self) -> Result<Vec<RootInfo>> {
            Ok(Vec::new())
        }
        fn node_info(&self, node: NodeId, _: Want) -> Result<NodeInfo> {
            self.push(format!("alone {node}"));
            Ok(NodeInfo::new(Stat::new(node, NodeKind::File, 0)))
        }
        fn read_dir(&self, _: NodeId, _: &mut dyn FnMut(DirEntry, Option<EntryStat>) -> ControlFlow<()>) -> Result<()> {
            Ok(())
        }
        fn lookup(&self, _: NodeId, _: &Name) -> Result<Option<Found>> {
            Ok(None)
        }
        fn open(self: Arc<Self>, _: NodeId, _: StreamId) -> Result<Box<dyn FileReader>> {
            Ok(Box::new(crate::read::MemReader::new(Vec::new())))
        }
        fn case_insensitive(&self, _: u64) -> bool {
            false
        }
    }

    impl InfosAhead for Ahead {
        type Ns = Fake;
        type Root<'a> = RootId;
        type Block = (u64, u64);
        type Batch<'a> = Vec<(u64, u64)>;

        fn ns(&self) -> &Arc<Fake> {
            &self.0
        }

        fn root(&self, root: RootId) -> Result<RootId> {
            self.0.fail("root")?;
            if root == RootId(7) {
                return Err(Error::not_found("root 7"));
            }
            Ok(root)
        }

        fn blocks(&self, root: &RootId, ids: &[u64], _: Want) -> Result<Vec<Vec<((u64, u64), u64)>>> {
            self.0.push(format!("plan {} {ids:?}", root.0));
            self.0.fail("blocks")?;
            let mut out: Vec<_> = ids
                .iter()
                .map(|&id| {
                    if id == 666 {
                        return Vec::new();
                    }
                    let mut v = vec![((root.0, id / 10), self.0.size)];
                    if id % 10 == 9 {
                        v.push(((root.0, id / 10 + 1), self.0.size));
                    }
                    v
                })
                .collect();
            if self.0.fail("short").is_err() {
                out.pop();
            }
            Ok(out)
        }

        fn read(&self, _: &RootId, blocks: &[(u64, u64)]) -> Result<Vec<(u64, u64)>> {
            self.0.push(format!("read {blocks:?}"));
            self.0.fail("read")?;
            Ok(blocks.to_vec())
        }

        fn info(&self, _: &RootId, batch: &Vec<(u64, u64)>, node: NodeId, _: Want) -> Result<NodeInfo> {
            self.0.push(format!("info {node} {batch:?}"));
            if node.id == 13 {
                self.0.fail("info")?;
            }
            let mut info = NodeInfo::new(Stat::new(node, NodeKind::File, 0));
            if node.id == 15
                && let Err(e) = self.0.fail("reader")
            {
                info.readers.push((StreamId::MAIN, Err(e)));
            }
            Ok(info)
        }
    }

    /// The indices handed and the call's result.
    fn run(ns: &Arc<Fake>, nodes: &[NodeId], stop_after: usize) -> (Vec<usize>, Result<()>) {
        let mut seen = Vec::new();
        let got = node_infos_ahead(
            &Ahead(ns.clone()),
            nodes,
            Want::default(),
            &mut InfoSink::new(&mut |i, info| {
                assert!(info.is_ok());
                seen.push(i);
                if seen.len() == stop_after { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
            }),
        );
        (seen, got)
    }

    fn n(root: u64, id: u64) -> NodeId {
        NodeId::new(root, id)
    }

    #[test]
    fn nodes_go_by_root_in_id_order_their_shared_blocks_read_once_per_batch() {
        let ns = Fake::with(HALF, None);
        let nodes = [n(1, 21), n(0, 12), n(1, 20), n(0, 11), n(0, 19)];
        let (seen, got) = run(&ns, &nodes, usize::MAX);
        got.unwrap();
        assert_eq!(seen, [3, 1, 4, 2, 0]);
        assert_eq!(
            ns.log(),
            [
                "plan 0 [11, 12, 19]",
                "read [(0, 1), (0, 2)]",
                "info 0:11 [(0, 1), (0, 2)]",
                "info 0:12 [(0, 1), (0, 2)]",
                "info 0:19 [(0, 1), (0, 2)]",
                "plan 1 [20, 21]",
                "read [(1, 2)]",
                "info 1:20 [(1, 2)]",
                "info 1:21 [(1, 2)]",
            ]
        );
    }

    /// Each batch owns every block its nodes need, those an earlier batch read too.
    #[test]
    fn a_batch_ends_at_the_budget_and_always_takes_one_node() {
        // A block fills a batch: id 10 in a batch of its own; 19 needs two blocks alone.
        let ns = Fake::with(AHEAD_BYTES, None);
        let (seen, got) = run(&ns, &[n(0, 10), n(0, 19), n(0, 20)], usize::MAX);
        got.unwrap();
        assert_eq!(seen, [0, 1, 2]);
        assert_eq!(
            ns.log()[1..],
            [
                "read [(0, 1)]",
                "info 0:10 [(0, 1)]",
                "read [(0, 1), (0, 2)]",
                "info 0:19 [(0, 1), (0, 2)]",
                "info 0:20 [(0, 1), (0, 2)]",
            ]
        );
    }

    #[test]
    fn a_root_that_does_not_open_and_a_node_without_blocks_still_get_their_infos() {
        let ns = Fake::with(HALF, None);
        let (seen, got) = run(&ns, &[n(7, 1), n(0, 666)], usize::MAX);
        got.unwrap();
        assert_eq!(seen, [1, 0]);
        assert_eq!(ns.log(), ["plan 0 [666]", "read []", "info 0:666 []", "alone 7:1"]);
    }

    /// A batch that does not read leaves its nodes to `node_info_opened`; a plan that fails
    /// leaves each node to read its own blocks.
    #[test]
    fn a_failed_read_falls_back_to_each_node_alone() {
        let ns = Fake::with(HALF, Some(("read", Error::corrupt("bad"))));
        let (seen, got) = run(&ns, &[n(0, 1), n(0, 2)], usize::MAX);
        got.unwrap();
        assert_eq!(seen, [0, 1]);
        assert_eq!(ns.log(), ["plan 0 [1, 2]", "read [(0, 0)]", "alone 0:1", "alone 0:2"]);

        let ns = Fake::with(HALF, Some(("blocks", Error::corrupt("bad"))));
        let (seen, got) = run(&ns, &[n(0, 1), n(0, 2)], usize::MAX);
        got.unwrap();
        assert_eq!(seen, [0, 1]);
        assert_eq!(ns.log(), ["plan 0 [1, 2]", "read []", "info 0:1 []", "info 0:2 []"]);
    }

    #[test]
    fn a_plan_of_the_wrong_length_is_an_error() {
        let ns = Fake::with(HALF, Some(("short", Error::corrupt("short"))));
        let (seen, got) = run(&ns, &[n(0, 1), n(0, 2)], usize::MAX);
        assert!(seen.is_empty());
        let e = got.unwrap_err();
        assert!(e.message().contains("internal error: the blocks of 2 nodes planned as 1"), "{e}");
    }

    #[test]
    fn a_cancel_anywhere_ends_the_call() {
        for at in ["root", "blocks", "read", "info", "reader"] {
            let ns = Fake::with(HALF, Some((at, Error::cancelled())));
            let (_, got) = run(&ns, &[n(0, 12), n(0, 13), n(0, 15)], usize::MAX);
            assert!(got.unwrap_err().is_cancelled(), "{at}");
        }
    }

    /// A reader failing otherwise stays with its node.
    #[test]
    fn a_reader_s_other_error_is_given_with_its_node() {
        let ns = Fake::with(HALF, Some(("reader", Error::corrupt("bad"))));
        let (seen, got) = run(&ns, &[n(0, 15)], usize::MAX);
        got.unwrap();
        assert_eq!(seen, [0]);
    }

    #[test]
    fn a_break_stops_the_call() {
        let ns = Fake::with(AHEAD_BYTES, None);
        let (seen, got) = run(&ns, &[n(0, 10), n(0, 20), n(1, 30)], 1);
        got.unwrap();
        assert_eq!(seen, [0]);
        assert_eq!(ns.log(), ["plan 0 [10, 20]", "read [(0, 1)]", "info 0:10 [(0, 1)]"]);
    }
}
