//! The volumes of the checkpoint [`ApfsFs`] uses (its superblock gives the object map and the
//! volume list): the container object map and every volume superblock.

use crate::ApfsFs;
use crate::format::btree::{ObjectLog, Reader, Resolve};
use crate::format::layout::NX_MAX_FILE_SYSTEMS;
use crate::format::omap::{ObjectMap, Virtual};
use crate::format::records::{ApfsSuperblock, OBJECT_TYPE_FS};
use fs_inspect_core::Scope;
use fs_inspect_core::StructureKind;
use fs_inspect_core::{Error, Result};

/// A volume superblock, as of the checkpoint in use.
#[derive(Debug, Clone)]
#[cfg_attr(not(any(test, feature = "change")), allow(dead_code, reason = "read by change tracking (`track`)"))]
pub struct Volume {
    /// Index in `nx_fs_oid[]`.
    pub index: usize,
    pub oid: u64,
    /// Transaction of the volume superblock.
    pub xid: u64,
    pub sb: ApfsSuperblock,
}

/// A slot of `nx_fs_oid[]` that is in use.
#[derive(Debug, Clone)]
#[cfg_attr(not(any(test, feature = "change")), allow(dead_code, reason = "read by change tracking (`track`)"))]
pub enum Slot {
    Ok(Box<Volume>),
    /// The superblock could not be read: the volume's files are not reported (its blocks are
    /// dirty).
    Bad {
        index: usize,
        oid: u64,
        error: Error,
    },
}

/// The container object map and the volumes of the checkpoint in use.
#[derive(Debug, Clone)]
#[cfg_attr(not(any(test, feature = "change")), allow(dead_code, reason = "read by change tracking (`track`)"))]
pub struct Container {
    pub reader: Reader,
    /// The container object map, as of the checkpoint.
    pub omap: ObjectMap,
    pub uuid: [u8; 16],
    /// Transaction of the checkpoint in use.
    pub xid: u64,
    /// `nx_next_xid` of that checkpoint.
    pub next_xid: u64,
    pub slots: Vec<Slot>,
}

impl Container {
    /// The volume superblocks of the checkpoint `fs` uses, read with `fs`'s source and limits,
    /// found through the container object map searched for each; the reader logs the objects
    /// read (now and later) to `log` while it records.
    pub fn open(fs: &ApfsFs, log: ObjectLog) -> Result<Self> {
        let geo = fs.geometry();
        let reader = Reader {
            blocks: geo.reader(fs.source())?,
            geo,
            limits: fs.limits().clone(),
            log,
            integrity: fs.integrity.clone(),
            omaps: fs.omaps.clone(),
            nodes: None,
            leaves: None,
        };
        let sb = fs.superblock();
        let xid = sb.hdr.xid;
        let omap = ObjectMap::open(&reader, sb.omap_oid, xid, StructureKind::ApfsContainerObjectMap)?;
        let res = Virtual { omap: &omap, block_size: reader.geo.block_size, seal: None };
        let n = (sb.max_file_systems as usize).clamp(1, NX_MAX_FILE_SYSTEMS);
        // Resolved one at a time (the oids share the map's nodes), then each superblock read at
        // once.
        let placed: Vec<(usize, u64, Result<u64>)> = sb
            .fs_oids
            .iter()
            .enumerate()
            .take(n)
            .filter(|&(_, &oid)| oid != 0)
            .map(|(index, &oid)| (index, oid, res.resolve(oid)))
            .collect();
        let read = reader.each(&placed, |(index, oid, paddr)| -> Result<Volume> {
            let (index, oid) = (*index, *oid);
            let (h, b) = reader.read_obj(paddr.clone()?, oid, OBJECT_TYPE_FS, StructureKind::ApfsVolumeSuperblock)?;
            let sb = ApfsSuperblock::parse(&b)?;
            if h.xid > xid {
                return Err(Error::corrupt(format!("volume superblock xid {} after checkpoint {xid}", h.xid)));
            }
            Ok(Volume { index, oid, xid: h.xid, sb })
        });
        let mut slots = Vec::new();
        for (&(index, oid, _), r) in placed.iter().zip(read) {
            match r {
                Ok(v) => slots.push(Slot::Ok(Box::new(v))),
                Err(e) => {
                    if e.scope() != Scope::Unit {
                        return Err(e);
                    }
                    slots.push(Slot::Bad { index, oid, error: e });
                }
            }
        }
        let (uuid, next_xid) = (sb.uuid, sb.next_xid);
        Ok(Container { reader, omap, uuid, xid, next_xid, slots })
    }
}
