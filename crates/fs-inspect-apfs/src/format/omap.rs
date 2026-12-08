//! Object maps (`omap_phys_t` and its B-tree of `omap_key_t` → `omap_val_t`): virtual object
//! ids to physical addresses, as of a transaction.

use crate::format::btree::{
    Cmp, Physical, Reader, Resolve, Seal, SealHash, check_root, ranges_leaves, walk, walk_range,
};
use crate::format::layout::OBJECT_TYPE_MASK;
use crate::format::records::{
    ApfsSuperblock, OBJ_PHYSICAL, OBJ_STORAGETYPE_MASK, OBJECT_TYPE_BTREE, OBJECT_TYPE_INTEGRITY_META,
    OBJECT_TYPE_OMAP, OMAP_VAL_DELETED, OMAP_VAL_ENCRYPTED, OMAP_VAL_NOHEADER, OmapPhys, OmapVal,
};
use fs_inspect_core::bytes::{u32_at, u64_at};
use fs_inspect_core::{Named, StructureKind};

/// `im_flags`: the volume was written since it was sealed.
const APFS_SEAL_BROKEN: u32 = 1;
use fs_inspect_core::{Error, Result};
use std::cmp::Ordering;

/// The object map at physical block `paddr`, its tree checked to be a physical B-tree; read
/// through `r`'s node cache, as its tree's nodes are.
fn omap_phys(r: &Reader, paddr: u64, what: StructureKind) -> Result<OmapPhys> {
    let (_, b) = r.take_obj(r.node_block(paddr, what.as_str())?, paddr, paddr, OBJECT_TYPE_OMAP, what)?;
    let om = OmapPhys::parse(&b)?;
    if om.tree_type & OBJECT_TYPE_MASK != OBJECT_TYPE_BTREE || om.tree_type & OBJ_STORAGETYPE_MASK != OBJ_PHYSICAL {
        return Err(Error::corrupt(format!("{what}: tree type {:#x}", om.tree_type)));
    }
    Ok(om)
}

/// Most bytes of object-map nodes a container keeps (some 6 million mappings), within the
/// process's cache budget: each node is read once while kept, however the map is read.
pub const OBJECT_MAP_BYTES: usize = 256 << 20;

/// An object map as of a transaction: virtual object ids to where each one's newest version
/// at or before it is. Read through the container's object-map nodes ([`Reader::omaps`]), so a
/// mapping costs the tree's depth in nodes, each read once while kept: what it reads grows with
/// the objects asked for. What uses every mapping (a walk of every file, the metadata) reads
/// them all first with [`for_each_mapping`](Self::for_each_mapping), its leaves read together.
#[derive(Debug, Clone)]
pub struct ObjectMap {
    /// Reads the tree, with the container's object-map nodes.
    r: Reader,
    tree_oid: u64,
    max_xid: u64,
    what: StructureKind,
    /// Its tree of snapshots (`om_snapshot_tree_oid`, physical; 0 for none).
    pub snapshot_tree_oid: u64,
}

impl ObjectMap {
    /// The object map at physical block `paddr` as of `max_xid`. Reads the map and its tree's
    /// root, so a map whose root does not read fails here.
    pub fn open(r: &Reader, paddr: u64, max_xid: u64, what: StructureKind) -> Result<Self> {
        let r = r.with_nodes(r.omaps.clone());
        let om = omap_phys(&r, paddr, what)?;
        check_root(&r, om.tree_oid, &Physical, OBJECT_TYPE_OMAP, what)?;
        Ok(ObjectMap { r, tree_oid: om.tree_oid, max_xid, what, snapshot_tree_oid: om.snapshot_tree_oid })
    }

    /// The newest mapping of `oid` at or before the transaction: its `xid` and value; `None`
    /// when there is none or it is deleted.
    pub fn mapping(&self, oid: u64) -> Result<Option<(u64, OmapVal)>> {
        let mut newest: Option<(u64, OmapVal)> = None;
        let cmp = |k: &[u8]| -> Result<Ordering> { Ok(u64_at(k, 0)?.cmp(&oid)) };
        walk_range(&self.r, self.tree_oid, &Physical, OBJECT_TYPE_OMAP, self.what, &cmp, &mut |k, v| {
            let xid = u64_at(k, 8)?;
            if u64_at(k, 0)? == oid && xid <= self.max_xid && newest.is_none_or(|(n, _)| xid > n) {
                newest = Some((xid, val(v)?));
            }
            Ok(())
        })?;
        Ok(newest.filter(|(_, v)| v.flags & OMAP_VAL_DELETED == 0))
    }

    /// Read the leaves holding the mappings of `oids` into the container's object-map nodes,
    /// the nodes above them a level at a time, all of `oids`' together ([`ranges_leaves`]), so
    /// their [`mapping`](Self::mapping)s read nothing more while the nodes are kept. A node that
    /// does not read is left to the mapping that needs it. Fails only when cancelled.
    pub fn prefetch(&self, oids: &[u64]) -> Result<()> {
        let mut oids = oids.to_vec();
        oids.sort_unstable();
        oids.dedup();
        let cmps: Vec<_> =
            oids.iter().map(|&oid| move |k: &[u8]| -> Result<Ordering> { Ok(u64_at(k, 0)?.cmp(&oid)) }).collect();
        let cmps: Vec<&Cmp<'_>> = cmps.iter().map(|c| c as &Cmp<'_>).collect();
        let found = match ranges_leaves(&self.r, self.tree_oid, &Physical, OBJECT_TYPE_OMAP, self.what, &cmps) {
            Ok(found) => found,
            Err(e) if e.is_cancelled() => return Err(e),
            Err(_) => return Ok(()),
        };
        let mut leaves: Vec<u64> = found.into_iter().flatten().flatten().filter(|&a| !self.r.cached(a)).collect();
        leaves.sort_unstable();
        leaves.dedup();
        self.r.prefetch(&leaves)
    }

    /// `f(oid, xid, value)` of every version at or before the transaction (not only the
    /// newest: snapshots hold the older ones), deleted ones too, in key order.
    pub fn for_each_mapping(&self, f: &mut dyn FnMut(u64, u64, OmapVal) -> Result<()>) -> Result<()> {
        walk(&self.r, self.tree_oid, &Physical, OBJECT_TYPE_OMAP, self.what, &mut |k, v| {
            let (oid, xid) = (u64_at(k, 0)?, u64_at(k, 8)?);
            if xid <= self.max_xid { f(oid, xid, val(v)?) } else { Ok(()) }
        })
    }
}

/// An `omap_val_t`.
fn val(v: &[u8]) -> Result<OmapVal> {
    Ok(OmapVal { flags: u32_at(v, 0)?, size: u32_at(v, 4)?, paddr: u64_at(v, 8)? })
}

/// The seal of volume `sb` (its integrity metadata, found through its object map `omap`:
/// `im_flags`, `im_hash_type`, the root hash at `im_root_hash_offset`); `None` for a volume not
/// sealed.
pub fn seal_of(r: &Reader, omap: &ObjectMap, sb: &ApfsSuperblock) -> Result<Option<Seal>> {
    if !sb.sealed() {
        return Ok(None);
    }
    let oid = sb.integrity_meta_oid;
    let (_, v) = omap.mapping(oid)?.ok_or_else(|| Error::corrupt(format!("integrity metadata {oid:#x} not mapped")))?;
    let (_, b) = r.read_obj(v.paddr, oid, OBJECT_TYPE_INTEGRITY_META, StructureKind::ApfsIntegrityMetadata)?;
    if u32_at(&b, 0x24)? & APFS_SEAL_BROKEN != 0 {
        return Ok(Some(Seal::Broken));
    }
    let t = u32_at(&b, 0x28)?;
    let h = SealHash::from_type(t)
        .ok_or_else(|| Error::unsupported(format!("sealed volume {}: hash type {t}", sb.name)))?;
    let at = u32_at(&b, 0x2C)? as usize;
    let got =
        b.get(at..at + h.len()).ok_or_else(|| Error::corrupt(format!("integrity metadata: root hash at {at}")))?;
    let mut root = [0u8; 64];
    root[..h.len()].copy_from_slice(got);
    Ok(Some(Seal::Intact(h, root)))
}

/// Resolves the virtual nodes of a tree through an object map, refusing encrypted objects
/// (which cannot be parsed) and multi-block objects; header-less ones are told apart
/// ([`Resolve::headerless`]).
#[derive(Debug, Clone, Copy)]
pub struct Virtual<'a> {
    pub omap: &'a ObjectMap,
    pub block_size: u32,
    /// The seal of the hashed trees' nodes (a sealed volume's).
    pub seal: Option<Seal>,
}

/// Raised (as `Unsupported`) when a node is encrypted; callers tell it apart by this text.
pub const ENCRYPTED_MSG: &str = "encrypted object";

impl Resolve for Virtual<'_> {
    fn resolve(&self, oid: u64) -> Result<u64> {
        let (_, v) =
            self.omap.mapping(oid)?.ok_or_else(|| Error::corrupt(format!("virtual object {oid:#x} not mapped")))?;
        if v.flags & OMAP_VAL_ENCRYPTED != 0 {
            return Err(Error::unsupported(format!("{ENCRYPTED_MSG} {oid:#x}")));
        }
        if v.size != self.block_size {
            return Err(Error::corrupt(format!("virtual object {oid:#x} of {} bytes", v.size)));
        }
        Ok(v.paddr)
    }

    fn prefetch(&self, oids: &[u64]) -> Result<()> {
        self.omap.prefetch(oids)
    }

    fn seal(&self) -> Option<Seal> {
        self.seal
    }

    fn headerless(&self, oid: u64) -> Result<Option<u64>> {
        Ok(self.omap.mapping(oid)?.filter(|(_, v)| v.flags & OMAP_VAL_NOHEADER != 0).map(|(xid, _)| xid))
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use fs_inspect_core::ErrorKind;
    use fs_inspect_io::NO_CONTEXT;
    use std::sync::Arc;

    /// A mapping in a test map: oid, xid, flags, size, physical address.
    type Entry = (u64, u64, u32, u32, u64);

    /// An object map of `leaves` (each sorted, in order): `OMAP` at block 1, its root index
    /// node at 2, the leaves from block 3 on.
    fn map_image(leaves: &[Vec<Entry>]) -> fs_inspect_io::DynSource {
        use crate::synth::volume::{BS, NodeSpec, node, omap_entry, omap_phys, put_block};
        const PHYS: u32 = 0x4000_0000;
        let entry = |&(oid, xid, flags, size, paddr): &Entry| {
            let (k, mut v) = omap_entry(oid, xid, paddr);
            v[..4].copy_from_slice(&flags.to_le_bytes());
            v[4..8].copy_from_slice(&size.to_le_bytes());
            (k, v)
        };
        let spec = |oid: u64, level: u16, flags: u16| NodeSpec {
            oid,
            xid: 9,
            kind: PHYS | if flags & 1 != 0 { 2 } else { 3 },
            subtype: OBJECT_TYPE_OMAP,
            flags,
            level,
            fixed: Some((16, 16)),
            info_flags: 0x10,
        };
        let mut img = vec![0u8; (64 * BS) as usize];
        put_block(&mut img, 1, &omap_phys(1, 9, 2));
        let mut index = Vec::new();
        for (i, leaf) in leaves.iter().enumerate() {
            let blk = 3 + i as u64;
            put_block(&mut img, blk, &node(&spec(blk, 0, 0x2), &leaf.iter().map(entry).collect::<Vec<_>>()));
            let mut k = leaf[0].0.to_le_bytes().to_vec();
            k.extend_from_slice(&leaf[0].1.to_le_bytes());
            index.push((k, blk.to_le_bytes().to_vec()));
        }
        put_block(&mut img, 2, &node(&spec(2, 1, 0x1), &index));
        Arc::new(fs_inspect_io::MemSource::new(img))
    }

    /// A two-level object map over leaves at 3, 4 and 5. Each oid has versions at several
    /// transactions; oid 0x30's versions straddle the boundary of leaves 3 and 4, and some
    /// newest versions are deleted.
    fn two_level() -> (fs_inspect_io::DynSource, Vec<Entry>) {
        let mut all: Vec<Entry> = Vec::new();
        for oid in (0x10..0x50u64).step_by(4) {
            for xid in [3, 5, 9] {
                let deleted = (oid / 4) % 3 == 0 && xid == 9;
                all.push((oid, xid, if deleted { OMAP_VAL_DELETED } else { 0 }, 4096, 0x100 + oid * 16 + xid));
            }
        }
        // Leaf 3 ends inside oid 0x30's versions.
        let cut = all.iter().position(|e| e.0 == 0x30).unwrap() + 1;
        let leaves = [all[..cut].to_vec(), all[cut..cut + 18].to_vec(), all[cut + 18..].to_vec()];
        (map_image(&leaves), all)
    }

    fn reader(src: &fs_inspect_io::DynSource) -> Reader {
        let geo = crate::format::container::Geometry { block_size: 4096, block_count: 64 };
        Reader {
            blocks: geo.reader(src).unwrap(),
            geo,
            limits: fs_inspect_core::Limits::default(),
            log: crate::format::btree::ObjectLog::default(),
            integrity: fs_inspect_core::Integrity::default(),
            omaps: Arc::default(),
            nodes: None,
            leaves: None,
        }
    }

    fn open(src: &fs_inspect_io::DynSource, max_xid: u64) -> ObjectMap {
        ObjectMap::open(&reader(src), 1, max_xid, StructureKind::ApfsVolumeObjectMap).unwrap()
    }

    /// A virtual object resolves to its block only when mapped, not deleted, not encrypted
    /// and one block long; header-less ones are told apart with their transaction.
    #[test]
    fn virtual_objects_resolve_only_when_readable() {
        let src = map_image(&[vec![
            (1, 5, 0, 4096, 100),
            (2, 6, OMAP_VAL_ENCRYPTED, 4096, 101),
            (3, 7, 0, 8192, 102),
            (4, 8, OMAP_VAL_DELETED, 4096, 103),
            (5, 9, OMAP_VAL_NOHEADER, 4096, 104),
        ]]);
        let omap = open(&src, 9);
        let v = Virtual { omap: &omap, block_size: 4096, seal: Some(Seal::Broken) };
        assert_eq!(v.seal(), Some(Seal::Broken));
        assert_eq!(v.resolve(1).unwrap(), 100);
        assert_eq!(v.resolve(5).unwrap(), 104);
        let e = v.resolve(2).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Unsupported);
        assert!(e.to_string().contains(&format!("{ENCRYPTED_MSG} 0x2")), "{e}");
        let e = v.resolve(3).unwrap_err();
        assert!(e.kind() == ErrorKind::Corrupt && e.to_string().contains("0x3 of 8192 bytes"), "{e}");
        for oid in [4, 99] {
            let e = v.resolve(oid).unwrap_err();
            assert!(e.to_string().contains("not mapped"), "{oid}: {e}");
        }
        assert_eq!(omap.mapping(4).unwrap(), None, "a deleted mapping is none");
        assert_eq!(v.headerless(5).unwrap(), Some(9));
        assert_eq!(v.headerless(1).unwrap(), None);
        assert_eq!(v.headerless(99).unwrap(), None);
    }

    /// A header-less lookup whose leaf does not read fails with the read's error, not as an
    /// object with a header.
    #[test]
    fn a_mapping_that_does_not_read_is_an_error() {
        let (src, _) = two_level();
        let mut img = src.read_vec(0, src.size() as usize, NO_CONTEXT).unwrap();
        img[5 * 4096 + 100] ^= 1;
        let src: fs_inspect_io::DynSource = Arc::new(fs_inspect_io::MemSource::new(img));
        let omap = open(&src, 100);
        let v = Virtual { omap: &omap, block_size: 4096, seal: None };
        assert!(v.headerless(0x10).unwrap().is_none(), "a leaf that reads");
        assert_eq!(v.headerless(0x48).unwrap_err().kind(), ErrorKind::Corrupt);
    }

    /// A mapping is the newest version at or before the transaction that `for_each_mapping`
    /// gives, none when that one is deleted or there is none, also for an oid whose versions
    /// span two leaves.
    #[test]
    fn a_mapping_is_the_newest_version_of_all_the_map_gives() {
        let (src, all) = two_level();
        for max_xid in [2, 3, 4, 5, 9, 100] {
            let omap = open(&src, max_xid);
            let mut every = Vec::new();
            omap.for_each_mapping(&mut |oid, xid, v| {
                every.push((oid, xid, v.flags, v.size, v.paddr));
                Ok(())
            })
            .unwrap();
            let want: Vec<Entry> = all.iter().copied().filter(|e| e.1 <= max_xid).collect();
            assert_eq!(every, want, "at {max_xid}");
            for oid in 0..0x58 {
                let newest = want
                    .iter()
                    .filter(|e| e.0 == oid)
                    .max_by_key(|e| e.1)
                    .filter(|e| e.2 & OMAP_VAL_DELETED == 0)
                    .map(|&(_, xid, flags, size, paddr)| (xid, OmapVal { flags, size, paddr }));
                assert_eq!(omap.mapping(oid).unwrap(), newest, "oid {oid:#x} at {max_xid}");
            }
        }
    }

    /// Opening a map reads the map and its root; a mapping reads only the leaves that may hold
    /// the oid, once.
    #[test]
    fn a_mapping_reads_only_the_leaves_it_needs() {
        let (src, _) = two_level();
        let counting = fs_inspect_io::CountingSource::new(src);
        let src: fs_inspect_io::DynSource = counting.clone();
        let omap = open(&src, 100);
        assert_eq!(counting.stats().reads, 2, "the map and its root");
        omap.mapping(0x48).unwrap();
        assert_eq!(counting.stats().reads, 3, "one leaf");
        omap.mapping(0x44).unwrap();
        assert_eq!(counting.stats().reads, 3, "the same leaf, kept");
        omap.mapping(0x30).unwrap();
        assert!(counting.stats().reads <= 5, "the two leaves its versions span");
    }

    /// Prefetching mappings reads every leaf they need together, once; their mappings then read
    /// nothing.
    #[test]
    fn prefetched_mappings_read_their_leaves_together() {
        let (src, _) = two_level();
        let counting = fs_inspect_io::CountingSource::new(src);
        let src: fs_inspect_io::DynSource = counting.clone();
        let omap = open(&src, 100);
        let before = counting.stats().reads;
        omap.prefetch(&[0x48, 0x10, 0x30, 0x10]).unwrap();
        assert_eq!(counting.stats().reads - before, 1, "leaves 3, 4 and 5 in one run");
        for oid in [0x10, 0x30, 0x48] {
            omap.mapping(oid).unwrap();
        }
        omap.prefetch(&[0x10, 0x30]).unwrap();
        assert_eq!(counting.stats().reads - before, 1, "the mappings and a second prefetch read nothing");
    }

    /// A container reads each object-map node once, however it is read: every mapping after a
    /// lookup reads only what the lookup did not, a map at another transaction nothing.
    #[test]
    fn object_map_nodes_are_read_once_per_container() {
        let (src, _) = two_level();
        let counting = fs_inspect_io::CountingSource::new(src);
        let src: fs_inspect_io::DynSource = counting.clone();
        let r = reader(&src);
        let what = StructureKind::ApfsVolumeObjectMap;
        let blocks = || counting.stats().bytes / 4096;
        let omap = ObjectMap::open(&r, 1, 100, what).unwrap();
        omap.mapping(0x48).unwrap();
        assert!(blocks() < 5, "a lookup reads part of the map");
        omap.for_each_mapping(&mut |_, _, _| Ok(())).unwrap();
        assert_eq!(blocks(), 5, "the two other leaves: every block of the map once");
        let older = ObjectMap::open(&r, 1, 5, what).unwrap();
        for oid in [0x10, 0x30, 0x4c] {
            older.mapping(oid).unwrap();
        }
        assert_eq!(blocks(), 5, "another transaction, the same nodes");
    }
}
