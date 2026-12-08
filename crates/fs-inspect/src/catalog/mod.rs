//! A set's volumes listed and named from what the disks hold ([`DiskSet::catalog`]): every
//! volume in the order the disks hold them, each named `Windows`, `Partition 3`,
//! `fedora`, `Macintosh HD`, and laid out in groups, one per disk holding its plain volumes
//! (`Disk 1`) and one per container (a volume group, an md array, a dynamic disk group, a
//! ZFS pool, by its own name). Where the guest systems mount each volume is apart from that
//! ([`DiskSet::mounts`]): it reads their configuration (a Windows SYSTEM hive, an fstab), which a
//! catalog never reads, so a name never depends on it.
//!
//! The rules:
//!
//! - A disk is `Disk {n}`, by its place in the set
//!   ([`DiskIndex`] + 1). A container is its own name (an md array's without its
//!   `host:` prefix), or `{KIND} {n}` (`LVM 1`, `md 1`, `LDM 1`, `ZFS 1`) without one.
//! - A volume is named by the first that applies: its logical volume's name; its file-system
//!   label; its GPT partition name, unless a partitioning tool's default; its partition type's
//!   name (`EFI System Partition`, `Recovery`); `Partition {n}`; `Volume`.
//! - APFS volumes: a System volume and its Data volume (one volume group) are `{name} (System)`
//!   and `{name}`, as Finder shows the pair.
//! - A name is unique in the set, without regard to case: volumes named alike each add where
//!   they are, ` ({group}, Partition {n})` or ` ({group})`; volumes still alike (at the same
//!   place: a disk given twice) add their key, ` ({key})`. A name is for people: it is the
//!   text as stored (a label may hold `/` or `:`), and it may change with what can be read (a
//!   label read once the bytes holding it are there). A volume's identity is its
//!   [`id`](CatalogVolume::id).
//! - [`Catalog::volumes`] is in the order the disks hold them: the disks in order, then the
//!   containers, each group's volumes by place in it.
//!
//! A catalog is what the volumes are, not handles to them: [`DiskSet::browse`] opens the one
//! a [`CatalogVolume::id`] names, sharing the file system the catalog opened to describe it.
//!
//! What is listed: every volume holding a file system to browse, whether it reads or not
//! ([`CatalogVolume::state`] says why not). A volume holding nothing to browse (raw, swap, an XFS
//! log) is left out. Each APFS volume of a container is listed, also one that is encrypted or
//! whose own structures cannot be read (nameless when its superblock is lost). Each place of the
//! set is in [`Catalog::disks`], with why its partitions cannot be read ([`DiskProblem`]): an
//! absent disk ([`DiskSpec::absent`](crate::DiskSpec::absent)), or a partition table damaged or
//! with bytes missing. A source that fails (a read error that is not damage, an access refused)
//! fails the catalog instead: what it hides is not known to be absent.
//!
//! [`DiskSet::mounts`] gives each catalog volume a guest mounts the one mount it is shown at,
//! by these rules: a mount a system makes wins over a ZFS dataset's own mount point that no
//! system claims; then the system owning the file system's family; then a mount of the default
//! root; then the shallowest path (`/` before `/home`); then the system living on the volume;
//! then the first system. A mount of any of the volume's roots counts (Fedora mounts its btrfs
//! subvolume `root` at `/`); an APFS volume's is its own root's (a macOS System volume at `/`,
//! its Data volume at `/System/Volumes/Data`).

mod layout;
mod mounts;
mod naming;
mod scan;

pub use mounts::{CatalogMounts, MountsProblem, MountsProblemKind};

use crate::CancelToken;
use crate::fs::{BrowseOptions, FsHandle, NodeId, RootId};
use crate::guest::{GuestOs, MountPoint};
use crate::set::{
    ContainerIndex, ContainerKind, DiskIndex, DiskProblem, DiskSet, Readability, VolumeEntry, VolumeIndex,
};
use fs_inspect_core::Named;
use fs_inspect_core::{Error, FsKind, Result};

/// A set's volumes ([`DiskSet::catalog`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Catalog {
    /// Every volume, in the order the disks hold them (see the [module](crate::catalog)).
    pub volumes: Vec<CatalogVolume>,
    /// The disks' groups first, in disk order, then the containers', in the set's order; a
    /// group without a volume is not listed.
    pub groups: Vec<CatalogGroup>,
    /// The set's disks, by place ([`DiskIndex`]).
    pub disks: Vec<CatalogDisk>,
}

/// A disk's or a container's volumes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CatalogGroup {
    pub of: GroupOf,
    /// Its identity, the same however the disks are given and whatever the group is named:
    /// `disk-{n}` (`n` the disk's [`GroupOf::Disk`] index plus 1), or a container's kind and UUID
    /// (`lvm-{uuid}`, `md-{uuid}`, `ldm-{uuid}`, `zfs-{pool guid}`; its name when it records
    /// none).
    pub key: String,
    /// Its name (`Disk 1`, `vg0`, `rpool`).
    pub name: String,
    /// The disks its volumes live on, by place in the set (from 0), sorted: a
    /// disk's own, or those holding a container's members.
    pub disks: Vec<DiskIndex>,
    /// Its volumes, by place in [`Catalog::volumes`], in that order.
    pub volumes: Vec<CatalogVolumeIndex>,
}

/// A catalog volume's identity ([`CatalogVolume::id`]): the set volume's
/// [`key`](crate::VolumeEntry::key), made only of facts every disk or member holding it records
/// (a partition GUID, a disk signature and offset, a logical volume or pool UUID, a place on the
/// disks), never of what is inside the volume. Not always a set volume's key: an APFS volume's
/// is its container's with `-vol-{index}`, its place in the container's `nx_fs_oid[]`.
/// [`DiskSet::browse`] opens the volume it names;
/// [`DiskSet::find_volume`](crate::DiskSet::find_volume) takes it too (an APFS volume's names
/// its container). Kept as text, it is read again with [`parse`](str::parse), which takes only
/// `[a-z0-9-]`: which volume it names, if any, only the set tells.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(transparent)]
pub struct CatalogVolumeId(String);

impl std::str::FromStr for CatalogVolumeId {
    type Err = Error;

    fn from_str(id: &str) -> Result<Self> {
        if id.is_empty() || !id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err(Error::invalid_argument(format!("{id:?} is no catalog volume id ([a-z0-9-])")));
        }
        Ok(CatalogVolumeId(id.to_owned()))
    }
}

impl CatalogVolumeId {
    /// The id of APFS volume `place` (its place in the container's `nx_fs_oid[]`) of the
    /// container whose set volume key is `container`.
    pub(crate) fn apfs(container: &str, place: u64) -> String {
        format!("{container}{APFS_PLACE}{place}")
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What separates an APFS volume's id from its container's key ([`CatalogVolumeId::apfs`]).
const APFS_PLACE: &str = "-vol-";

/// The volume of `volumes` catalog volume `id` names, and the APFS volume of it (its place in
/// the container) when it is one: an id is a volume's key, or an APFS container's with
/// `-vol-{index}` (a volume's own key can read the same way: an LV named `x-vol-2` is that LV).
pub(crate) fn catalog_target<'v>(volumes: &'v [VolumeEntry], id: &str) -> Option<(&'v VolumeEntry, Option<RootId>)> {
    if let Some(v) = volumes.iter().find(|v| v.key == id && v.fs_kind != Some(FsKind::Apfs)) {
        return Some((v, None));
    }
    let (key, place) = id.rsplit_once(APFS_PLACE)?;
    let place = place.parse().ok()?;
    let v = volumes.iter().find(|v| v.key == key && v.fs_kind == Some(FsKind::Apfs))?;
    Some((v, Some(RootId(place))))
}

impl AsRef<str> for CatalogVolumeId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for CatalogVolumeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

crate::set::index_types! {
    /// Group `n` of a catalog: [`Catalog::groups`]`[n]`.
    CatalogGroupIndex,
    /// Volume `n` of a catalog: [`Catalog::volumes`]`[n]`.
    CatalogVolumeIndex,
}

fs_inspect_io::tagged_enum! {
    /// What a group is.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum GroupOf ("group basis") kind GroupOfKind {
        /// A disk: its partitions (or itself) that no container claims.
        Disk(DiskIndex) = 1 => "disk",
        /// A container spanning or splitting disks.
        Container { kind: ContainerKind, index: ContainerIndex } = 2 => "container",
    }
}

/// A place of the set ([`Catalog::disks`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CatalogDisk {
    /// Why its partitions cannot be read, if they cannot (an absent disk's, or its partition
    /// table's): then none of its volumes is known.
    pub problem: Option<DiskProblem>,
}

/// A volume.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CatalogVolume {
    pub volume: VolumeIndex,
    /// Its group, by place in [`Catalog::groups`].
    pub group: CatalogGroupIndex,
    /// Its name (`Windows`, `fedora`, `EFI System Partition`), unique in the set (see the
    /// [module](crate::catalog)). It may change with what can be read; the volume's identity is
    /// its `id`.
    pub name: String,
    /// Its identity, the same however the disks are given and whatever of them can be read.
    /// [`DiskSet::browse`] opens it.
    pub id: CatalogVolumeId,
    /// The file system the set's probe recognized
    /// ([`VolumeEntry::fs_kind`](crate::VolumeEntry::fs_kind)), whether it reads or not.
    pub fs_kind: Option<FsKind>,
    /// The file system's label (an APFS volume's name).
    pub label: Option<String>,
    /// Bytes its file system spans ([`FsInfo::size`](crate::FsInfo::size)), an APFS volume's
    /// being its container's, when it opened; `None` when it did not. Known from opening it:
    /// no read of its own.
    pub size: Option<u64>,
    /// The disks it lives on, by place in the set (from 0), sorted.
    pub disks: Vec<DiskIndex>,
    /// Whether its file system and the root it shows opened, or why they cannot be read.
    pub state: CatalogState,
}

fs_inspect_io::tagged_enum! {
    /// Whether a catalog volume reads ([`CatalogVolume::state`]).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum CatalogState ("catalog state") kind CatalogStateKind {
        /// Its file system opened and the root it shows reads: in full, or through redundancy
        /// with members missing ([`Readability::Degraded`]).
        Readable { readability: Readability } = 1 => "readable",
        /// Why it cannot be read.
        Unreadable(DiskProblem) = 2 => "unreadable",
    }
}

/// A catalog volume's file system opened to browse ([`DiskSet::browse`]), and the root the
/// catalog shows of it: the default root (btrfs's default subvolume, a ZFS pool's root
/// dataset), an APFS volume.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CatalogRoot {
    pub fs: FsHandle,
    /// The root's directory (its root: [`NodeId::root`]).
    pub node: NodeId,
    /// The file system the set's probe recognized ([`CatalogVolume::fs_kind`]).
    pub fs_kind: FsKind,
}

/// Where a guest mounts a catalog volume ([`DiskSet::mounts`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CatalogMount {
    /// The volume ([`CatalogVolume::id`]).
    pub volume: CatalogVolumeId,
    pub by: MountBy,
    /// A drive (`C:`) or a path (`/boot/efi`).
    pub at: MountPoint,
}

fs_inspect_io::tagged_enum! {
    /// Who mounts a volume.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum MountBy ("mounted by") kind MountByKind {
        /// A guest system on the disks.
        System(GuestOs) = 1 => "system",
        /// No system on the disks claims it: a ZFS dataset's own mount point.
        Unclaimed = 2 => "unclaimed",
    }
}

impl DiskSet {
    /// The set's volumes listed, laid out in groups and named from what the disks hold (see
    /// the [module](crate::catalog)); no guest system's configuration is read. Each volume's
    /// file system is opened (several at a time) to tell what it is and whether it reads;
    /// [`browse`](Self::browse) hands it out. Fails when cancelled, or when a source fails (an
    /// error of [`Scope::Source`](crate::Scope::Source)): reading a partition table, where a
    /// container's metadata may be, or a volume's file system; the error says which disk or
    /// volume. Such a failure is not kept: calling again reads again.
    pub fn catalog(&self, cancel: Option<&CancelToken>) -> Result<Catalog> {
        fs_inspect_io::cancel::with_bound(cancel, || {
            let mut found = scan::scan(self)?;
            let disks = self.disks().len();
            let (facts, layout) = layout::set_facts(&found, disks);
            let mut names = naming::name_set(&facts);
            naming::make_unique(&facts, &mut names);
            let order = naming::volume_order(&facts);
            let disks = std::mem::take(&mut found.disks);
            let (volumes, groups) = layout::assemble(found, &layout, &names, &order);
            Ok(Catalog { volumes, groups, disks })
        })
    }

    /// The file system of the catalog volume `id` names, opened to browse as `opts` says, and
    /// the root the catalog shows of it: the same file system the [catalog](Self::catalog)
    /// opened (opening is kept per set, see [`open_volume`](Self::open_volume)). `NotFound`
    /// when no volume of the set has that id; when the volume cannot be read, the error of
    /// what its catalog state says ([`DiskProblem::error_kind`](crate::DiskProblem::error_kind)),
    /// or the error a source gave. Fails when cancelled.
    pub fn browse(
        &self,
        id: &CatalogVolumeId,
        opts: &BrowseOptions,
        cancel: Option<&CancelToken>,
    ) -> Result<CatalogRoot> {
        fs_inspect_io::cancel::with_bound(cancel, || {
            let (v, apfs) = self.catalog_volume(id)?;
            let unreadable = |why: crate::DiskProblem| {
                Error::new(why.error_kind(), format!("volume {id} cannot be read ({})", why.as_str()))
            };
            let missing = || Error::not_found(format!("no catalog volume {id} on these disks"));
            let (fs, fs_kind, roots) = match scan::open(self, &v, opts)? {
                scan::Opened::Open { handle, fs_kind, roots, .. } => (*handle, fs_kind, roots),
                // A volume without a file system to browse is not one of the catalog's.
                scan::Opened::Nothing => return Err(missing()),
                scan::Opened::Unreadable(why) => return Err(unreadable(why)),
            };
            let r = match apfs {
                Some(n) => roots.into_iter().find(|r| r.root.0 == n.0).ok_or_else(missing)?,
                None => roots.into_iter().next().ok_or_else(|| unreadable(crate::DiskProblem::Damaged))?,
            };
            match scan::root_state(&r, &v.key, v.readable)? {
                CatalogState::Readable { .. } => Ok(CatalogRoot { fs, node: r.node, fs_kind }),
                CatalogState::Unreadable(why) => Err(unreadable(why)),
            }
        })
    }

    /// The set volume a catalog volume `id` names ([`catalog_target`]).
    fn catalog_volume(&self, id: &CatalogVolumeId) -> Result<(crate::VolumeEntry, Option<RootId>)> {
        catalog_target(self.volumes(None)?, id.as_str())
            .map(|(v, apfs)| (v.clone(), apfs))
            .ok_or_else(|| Error::not_found(format!("no catalog volume {id} on these disks")))
    }
}
