//! Where the guest systems mount each catalog volume ([`DiskSet::mounts`]): the one mount a
//! volume is shown at, chosen among what the systems' configuration says (the rules are in the
//! [module docs](super)).

use fs_inspect_core::{FsFamily, FsKind, Result};

use super::scan::{self, Found};
use super::{CatalogMount, CatalogVolumeId, MountBy};
use crate::CancelToken;
use crate::DiskProblem;
use crate::guest::{Guest, GuestOs, MountPoint};
use crate::set::{DiskSet, Ix, VolumeIndex};

/// Where the guest systems on a set's disks mount its catalog volumes ([`DiskSet::mounts`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CatalogMounts {
    /// The mount each volume a guest mounts is shown at, one per volume, in the set's order.
    pub mounts: Vec<CatalogMount>,
    /// What of the guest systems could not be read: the mounts it would have given are missing.
    pub problems: Vec<MountsProblem>,
}

fs_inspect_io::tagged_enum! {
    /// What of the guest systems on a set could not be read ([`CatalogMounts::problems`]).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum MountsProblem ("mounts problem") kind MountsProblemKind {
        /// No guest system is known: the search failed, by what the disks hold.
        GuestUnknown(DiskProblem) = 1 => "guest_unknown",
        /// A volume a system may be on: its file system, or the system's files on it (an fstab, a
        /// Windows SYSTEM hive), could not be read. The other systems are known.
        GuestUnread { volume: VolumeIndex, why: DiskProblem } = 2 => "guest_unread",
    }
}

impl DiskSet {
    /// Where the guest systems on the set's disks mount its catalog volumes, each volume at the
    /// one mount it is shown at (see the [module](crate::catalog)). It reads the systems'
    /// configuration (a Windows SYSTEM hive, an fstab) once per set. Fails when cancelled or
    /// when a source fails, as a catalog does; what of the guest systems cannot be read is in
    /// [`CatalogMounts::problems`], the details in [`diagnostics`](Self::diagnostics).
    pub fn mounts(&self, cancel: Option<&CancelToken>) -> Result<CatalogMounts> {
        fs_inspect_io::cancel::with_bound(cancel, || {
            let (guest, problems) = match self.guest(None) {
                Ok(g) => {
                    let unread = g.unread.iter().filter_map(|&(volume, kind)| {
                        Some(MountsProblem::GuestUnread { volume, why: DiskProblem::of(kind)? })
                    });
                    (g, unread.collect())
                }
                Err(e) => match DiskProblem::of(e.kind()) {
                    Some(why) => {
                        return Ok(CatalogMounts {
                            mounts: Vec::new(),
                            problems: vec![MountsProblem::GuestUnknown(why)],
                        });
                    }
                    None => return Err(e.context("reading the guest systems")),
                },
            };
            if guest.mounts.is_empty() {
                return Ok(CatalogMounts { mounts: Vec::new(), problems });
            }
            let found = scan::scan(self)?.found;
            let mounts = found.iter().filter_map(|f| mount_of(guest, f)).collect();
            Ok(CatalogMounts { mounts, problems })
        })
    }
}

/// The mount catalog volume `f` is shown at, among `guest`'s.
fn mount_of(guest: &Guest, f: &Found) -> Option<CatalogMount> {
    let apfs = f.fs == Some(FsKind::Apfs);
    // An APFS volume is one root of its container; any other volume, every root of it.
    let on = |volume: VolumeIndex, root| volume == f.volume && (!apfs || f.root == Some(root));
    let offers = guest.mounts.iter().filter(|m| on(m.volume, m.root)).filter_map(|m| {
        let by = match m.system {
            Some(s) => {
                let system = guest.systems.get(s.ix())?;
                Some((s.ix(), system.os, on(system.volume, system.root)))
            }
            None => None,
        };
        Some(Offer { by, at: m.at.clone(), default_root: f.root == Some(m.root) })
    });
    let chosen = choose(f.fs.map(FsKind::family), offers)?;
    let by = chosen.by.map_or(MountBy::Unclaimed, |(_, os, _)| MountBy::System(os));
    Some(CatalogMount { volume: CatalogVolumeId(f.facts.key.clone()), by, at: chosen.at })
}

/// A mount of a volume, as the choice weighs it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Offer {
    /// The system making it (its place among the guest's systems, its kind, and whether it lives
    /// on the volume); `None` for a ZFS dataset's own mount point no system claims.
    by: Option<(usize, GuestOs, bool)>,
    at: MountPoint,
    /// Whether it mounts the volume's default root (not another btrfs subvolume or ZFS dataset).
    default_root: bool,
}

/// The offer a volume of `family` is shown at (the rules are in the [module docs](super)).
fn choose(family: Option<FsFamily>, offers: impl Iterator<Item = Offer>) -> Option<Offer> {
    offers.min_by_key(|o| {
        let owner = o.by.is_some_and(|(_, os, _)| family.is_some_and(|f| owns(os, f)));
        let lives_here = o.by.is_some_and(|(_, _, here)| here);
        let system = o.by.map_or(usize::MAX, |(s, _, _)| s);
        let at = o.at.to_string();
        (o.by.is_none(), !owner, !o.default_root, depth(&at), !lives_here, system, at)
    })
}

/// Whether file systems of `family` are `os`'s own.
fn owns(os: GuestOs, family: FsFamily) -> bool {
    match os {
        GuestOs::Windows => matches!(family, FsFamily::Ntfs | FsFamily::Refs | FsFamily::Fat | FsFamily::ExFat),
        GuestOs::Linux => matches!(family, FsFamily::Ext | FsFamily::Xfs | FsFamily::Btrfs | FsFamily::Zfs),
        GuestOs::MacOs => family == FsFamily::Apfs,
    }
}

/// How deep mount point `at` is: 0 for `/` and a drive (`C:`), 1 for `/home`, 2 for `/var/log`.
fn depth(at: &str) -> usize {
    at.split(['/', '\\']).filter(|s| !s.is_empty() && !s.ends_with(':')).count()
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    #![allow(clippy::unwrap_used)] // test code

    use super::*;

    fn at(at: &str) -> MountPoint {
        match at.strip_suffix(':').and_then(|l| l.parse::<char>().ok()) {
            Some(letter) => MountPoint::Letter(letter),
            None => MountPoint::Path(at.to_owned()),
        }
    }

    /// A mount of the default root by system `system` of kind `os`.
    fn by(system: usize, os: GuestOs, here: bool, to: &str) -> Offer {
        Offer { by: Some((system, os, here)), at: at(to), default_root: true }
    }

    fn below(o: Offer) -> Offer {
        Offer { default_root: false, ..o }
    }

    fn chosen(family: FsFamily, offers: Vec<Offer>) -> String {
        choose(Some(family), offers.into_iter()).unwrap().at.to_string()
    }

    #[test]
    fn in_a_dual_boot_the_system_owning_the_family_shows_the_volume() {
        // Windows mounts the NTFS data volume as D:, Linux as /mnt/data; Linux mounts its ext4
        // root, which Windows (with a driver) sees as E:.
        let data = vec![by(1, GuestOs::Linux, false, "/mnt/data"), by(0, GuestOs::Windows, false, "D:")];
        assert_eq!(chosen(FsFamily::Ntfs, data), "D:");
        let linux = vec![by(0, GuestOs::Windows, false, "E:"), by(1, GuestOs::Linux, true, "/")];
        assert_eq!(chosen(FsFamily::Ext, linux), "/");
    }

    #[test]
    fn with_two_windows_installs_the_system_on_the_volume_wins_else_the_first() {
        let second = vec![by(0, GuestOs::Windows, false, "E:"), by(1, GuestOs::Windows, true, "C:")];
        assert_eq!(chosen(FsFamily::Ntfs, second), "C:");
        let shared = vec![by(1, GuestOs::Windows, false, "F:"), by(0, GuestOs::Windows, false, "G:")];
        assert_eq!(chosen(FsFamily::Ntfs, shared), "G:");
    }

    #[test]
    fn a_mount_of_the_default_root_wins_then_the_shallowest() {
        // Fedora: `/` and `/home` are the subvolumes `root` and `home`.
        let fedora = vec![below(by(0, GuestOs::Linux, true, "/home")), below(by(0, GuestOs::Linux, true, "/"))];
        assert_eq!(chosen(FsFamily::Btrfs, fedora.clone()), "/");
        let with_top = [fedora, vec![by(0, GuestOs::Linux, true, "/data")]].concat();
        assert_eq!(chosen(FsFamily::Btrfs, with_top), "/data");
    }

    #[test]
    fn a_mount_no_system_claims_comes_after_the_systems_mounts() {
        let tank = |to: &str| Offer { by: None, at: at(to), default_root: false };
        assert_eq!(chosen(FsFamily::Zfs, vec![tank("/tank/media"), tank("/tank")]), "/tank");
        let claimed = vec![tank("/tank"), below(by(0, GuestOs::Linux, false, "/srv/tank"))];
        assert_eq!(chosen(FsFamily::Zfs, claimed), "/srv/tank");
    }

    #[test]
    fn no_offer_no_mount() {
        assert_eq!(choose(Some(FsFamily::Ext), std::iter::empty()), None);
    }
}
