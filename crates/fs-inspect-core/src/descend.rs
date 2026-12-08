//! Many lookups down one tree together, a level at a time.
//!
//! A batch of lookups (the records of a directory's entries, the mappings of a level's nodes)
//! that each walk down from the root would read every node on its way one after another,
//! waiting on each read: on a remote disk, a round trip per node. [`descend`] walks them all
//! together instead: every node of a level, of every lookup, is handed to the caller's `fetch`
//! at once, so the ones not cached yet go out together (at the queue depth, see
//! `fs_inspect_io::batch`), and only then parsed, in order, on the calling thread. What waits
//! on the disk is the tree's height, not the number of lookups.

use crate::{Error, Result};
use std::collections::HashMap;
use std::hash::Hash;

/// Where the lookups passing through one node go, as `visit` tells [`descend`]: each lookup
/// goes [`down`](Self::down) to a child (one or several) or is [`found`](Self::found) done with
/// something (a leaf), or neither when the node holds nothing for it.
#[derive(Debug)]
pub struct Steps<N, L> {
    down: Vec<(usize, N)>,
    found: Vec<(usize, L)>,
}

impl<N, L> Steps<N, L> {
    /// Lookup `lookup` goes down to `child`.
    pub fn down(&mut self, lookup: usize, child: N) {
        self.down.push((lookup, child));
    }

    /// Lookup `lookup` found `x`.
    pub fn found(&mut self, lookup: usize, x: L) {
        self.found.push((lookup, x));
    }
}

/// Walk `lookups` lookups (numbered from 0) down a tree from `root`, together, a level at a
/// time. For each level, `fetch` gets its nodes (each once, whichever lookups pass through it)
/// before any is visited, to read those not cached together; then `visit(node, lookups, steps)`
/// tells, in `steps`, where the lookups passing through `node` go. Returns, per lookup, what it
/// found in the order found, or `None` when a node on its way failed (`visit`'s error; its own
/// lookup meets the error again). A cancel, from `fetch` or `visit`, ends the call, as does any
/// error of `fetch`. More than `limit` nodes visited (shared children: a hostile DAG) fails as a
/// limit of `what`.
pub fn descend<N: Clone + Eq + Hash, L>(
    root: N,
    lookups: usize,
    limit: u64,
    what: &str,
    mut fetch: impl FnMut(&[N]) -> Result<()>,
    mut visit: impl FnMut(&N, &[usize], &mut Steps<N, L>) -> Result<()>,
) -> Result<Vec<Option<Vec<L>>>> {
    let mut found: Vec<Option<Vec<L>>> = (0..lookups).map(|_| Some(Vec::new())).collect();
    let mut level: Vec<(N, Vec<usize>)> = if lookups == 0 { Vec::new() } else { vec![(root, (0..lookups).collect())] };
    let mut visited: u64 = 0;
    while !level.is_empty() {
        visited += level.len() as u64;
        if visited > limit {
            return Err(Error::limit(format!("{what}: more than {limit} nodes")));
        }
        fetch(&level.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>())?;
        let mut next: Vec<(N, Vec<usize>)> = Vec::new();
        let mut at: HashMap<N, usize> = HashMap::new();
        for (node, through) in level {
            // A lookup that failed through another node of this level goes no further.
            let through: Vec<usize> = through.into_iter().filter(|&l| found[l].is_some()).collect();
            if through.is_empty() {
                continue;
            }
            let mut steps = Steps { down: Vec::new(), found: Vec::new() };
            match visit(&node, &through, &mut steps) {
                Ok(()) => {
                    for (l, x) in steps.found {
                        if let Some(v) = found.get_mut(l).and_then(Option::as_mut) {
                            v.push(x);
                        }
                    }
                    for (l, child) in steps.down {
                        let i = *at.entry(child.clone()).or_insert_with(|| {
                            next.push((child, Vec::new()));
                            next.len() - 1
                        });
                        next[i].1.push(l);
                    }
                }
                Err(e) if e.is_cancelled() => return Err(e),
                Err(_) => {
                    for l in through {
                        found[l] = None;
                    }
                }
            }
        }
        // A lookup reaching a child from several parents passes it once.
        for (_, through) in &mut next {
            through.sort_unstable();
            through.dedup();
        }
        level = next;
    }
    Ok(found)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::ErrorKind;

    /// A tree of three levels: root 0 over 1 and 2, 1 over leaves 10 and 11, 2 over 12 and 13.
    /// A lookup for a leaf goes down to it, `99` finds nothing.
    fn children(n: u32) -> &'static [u32] {
        match n {
            0 => &[1, 2],
            1 => &[10, 11],
            2 => &[12, 13],
            _ => &[],
        }
    }

    /// What each lookup found, and the nodes of each fetch.
    type Ran = (Result<Vec<Option<Vec<u32>>>>, Vec<Vec<u32>>);

    fn run(keys: &[u32], fail: Option<u32>) -> Ran {
        let mut fetched = Vec::new();
        let got = descend(
            0u32,
            keys.len(),
            100,
            "test tree",
            |nodes| {
                fetched.push(nodes.to_vec());
                Ok(())
            },
            |&n, through, steps| {
                if Some(n) == fail {
                    return Err(Error::corrupt("bad node"));
                }
                for &l in through {
                    let key = keys[l];
                    if children(n).is_empty() {
                        if n == key {
                            steps.found(l, n);
                        }
                        continue;
                    }
                    for &c in children(n) {
                        // Down every child whose subtree holds the key.
                        if c == key || children(c).contains(&key) {
                            steps.down(l, c);
                        }
                    }
                }
                Ok(())
            },
        );
        (got, fetched)
    }

    /// Every level is fetched once, each node in it once however many lookups pass through it:
    /// what waits on the disk is the height, not the lookups.
    #[test]
    fn each_level_is_fetched_once_with_every_lookup_s_nodes() {
        let (got, fetched) = run(&[13, 10, 11, 99, 13], None);
        assert_eq!(got.unwrap(), [Some(vec![13]), Some(vec![10]), Some(vec![11]), Some(vec![]), Some(vec![13])]);
        assert_eq!(fetched, [vec![0], vec![2, 1], vec![13, 10, 11]]);
        let (got, fetched) = run(&[], None);
        assert!(got.unwrap().is_empty() && fetched.is_empty());
    }

    /// A node that fails fails the lookups through it only; a cancel ends the call.
    #[test]
    fn a_failed_node_fails_its_lookups_and_a_cancel_all() {
        let (got, _) = run(&[10, 12, 13], Some(2));
        assert_eq!(got.unwrap(), [Some(vec![10]), None, None]);
        let got = descend::<u32, u32>(0, 1, 100, "test tree", |_| Ok(()), |_, _, _| Err(Error::cancelled()));
        assert!(got.unwrap_err().is_cancelled());
        let got = descend::<u32, u32>(0, 1, 100, "test tree", |_| Err(Error::io("gone")), |_, _, _| Ok(()));
        assert_eq!(got.unwrap_err().kind(), ErrorKind::Io);
    }

    /// A lookup that reaches one node down several ways is passed it once; shared children
    /// past the limit fail the call.
    #[test]
    fn shared_children_are_visited_once_and_bounded() {
        let mut seen = Vec::new();
        let got = descend::<u32, u32>(
            0,
            1,
            100,
            "dag",
            |_| Ok(()),
            |&n, through, steps| {
                seen.push((n, through.to_vec()));
                if n < 3 {
                    steps.down(0, n + 1);
                    steps.down(0, n + 1);
                } else {
                    steps.found(0, n);
                }
                Ok(())
            },
        );
        assert_eq!(got.unwrap(), [Some(vec![3])]);
        assert_eq!(seen, [(0, vec![0]), (1, vec![0]), (2, vec![0]), (3, vec![0])]);
        let e = descend::<u32, u32>(
            0,
            1,
            3,
            "dag",
            |_| Ok(()),
            |&n, _, steps| {
                steps.down(0, n + 1);
                Ok(())
            },
        )
        .unwrap_err();
        assert!(e.kind() == ErrorKind::Limit && e.to_string().contains("dag: more than 3 nodes"), "{e}");
    }
}
