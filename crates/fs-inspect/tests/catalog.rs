//! A set's catalog ([`DiskSet::catalog`]) and its guest systems' mounts ([`DiskSet::mounts`]):
//! the groups, volume names and mounts of the guest fixtures (Linux on LVM over two disks, btrfs
//! subvolumes, Ubuntu on ZFS, a macOS container) and of a ZFS mirror, a leg of it, and a stripe's
//! member alone.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use fs_inspect::io::SourceError;
use fs_inspect_core::Scope;
use std::sync::Arc;

use fs_inspect::BlockSource;
use fs_inspect::{
    ContainerKind, DeviceRef, DiskIndex, DiskProblem, DiskSet, DiskSpec, ErrorKind, FsKind, OpenOptions, Readability,
    VolumeLocation, catalog::Catalog, catalog::CatalogRoot, catalog::CatalogState, catalog::CatalogVolume,
    catalog::CatalogVolumeId, catalog::GroupOf, catalog::MountBy, catalog::MountsProblem, fs::BrowseOptions,
    guest::GuestOs,
};
use fs_inspect::{NO_CONTEXT, ReadContext};
use fs_inspect_testkit::sparse::SparseSource;

fn open(fixtures: &[&str]) -> DiskSet {
    let specs: Vec<DiskSpec> = fixtures
        .iter()
        .map(|f| DiskSpec::source(Arc::new(SparseSource::open(fs_inspect_testkit::fixture(f)))).raw())
        .collect();
    DiskSet::open(&specs, &OpenOptions::default(), None).unwrap()
}

fn catalog(fixtures: &[&str]) -> Catalog {
    open(fixtures).catalog(None).unwrap()
}

fn names(c: &Catalog) -> Vec<(String, Vec<String>)> {
    c.groups
        .iter()
        .map(|g| (g.name.clone(), g.volumes.iter().map(|&i| c.volumes[i.0 as usize].name.clone()).collect()))
        .collect()
}

fn owned(groups: &[(&str, &[&str])]) -> Vec<(String, Vec<String>)> {
    groups.iter().map(|(g, v)| ((*g).to_owned(), v.iter().map(|s| (*s).to_owned()).collect())).collect()
}

/// The volume of `c` named `name`.
fn named<'a>(c: &'a Catalog, name: &str) -> &'a CatalogVolume {
    c.volumes.iter().find(|v| v.name == name).unwrap_or_else(|| panic!("no {name:?} in {:?}", in_order(c)))
}

/// `v`'s file system and root browsed through `set`, when it reads: browsing it fails, with
/// the error its state says, exactly when the catalog says it cannot be read.
fn opened(set: &DiskSet, v: &CatalogVolume) -> Option<CatalogRoot> {
    let r = set.browse(&v.id, &BrowseOptions::default(), None);
    match v.state {
        CatalogState::Readable { .. } => Some(r.unwrap_or_else(|e| panic!("{}: {e}", v.name))),
        CatalogState::Unreadable(why) => {
            assert_eq!(r.map(|_| ()).unwrap_err().kind(), why.error_kind(), "{}", v.name);
            None
        }
        _ => panic!("{v:?}"),
    }
}

/// Why `v` cannot be read, when it cannot.
fn why(v: &CatalogVolume) -> Option<DiskProblem> {
    match v.state {
        CatalogState::Unreadable(why) => Some(why),
        _ => None,
    }
}

/// Where the guest systems of `set` mount each volume of its catalog `c`, by name: who and where.
fn mounts(set: &DiskSet, c: &Catalog) -> Vec<(String, MountBy, String)> {
    let mounts = set.mounts(None).unwrap();
    c.volumes
        .iter()
        .filter_map(|v| {
            let m = mounts.mounts.iter().find(|m| m.volume == v.id)?;
            Some((v.name.clone(), m.by, m.at.to_string()))
        })
        .collect()
}

/// Whether `v` reads through redundancy, members missing.
fn degraded(v: &CatalogVolume) -> bool {
    matches!(v.state, CatalogState::Readable { readability: Readability::Degraded, .. })
}

#[test]
fn volumes_are_named_from_what_the_disks_hold() {
    let linux_set = open(&["guest/linux/lvm-disk1.fsbs", "guest/linux/lvm-disk2.fsbs"]);
    let linux = linux_set.catalog(None).unwrap();
    assert_eq!(names(&linux), owned(&[("Disk 1", &["EFI", "boot"]), ("vg0", &["root", "home", "data"])]));
    assert!(matches!(linux.groups[1].of, GroupOf::Container { kind: ContainerKind::Lvm, .. }));
    assert_eq!(linux.groups[0].of, GroupOf::Disk(DiskIndex(0)));
    // A group's key: the disk's number, a container's kind and UUID (lowercase).
    assert_eq!(linux.groups[0].key, "disk-1");
    let vg = &linux.groups[1].key;
    assert!(vg.starts_with("lvm-") && vg.len() > 4 && *vg == vg.to_lowercase(), "{vg}");
    let swapped = catalog(&["guest/linux/lvm-disk2.fsbs", "guest/linux/lvm-disk1.fsbs"]);
    assert_eq!(swapped.groups.iter().find(|g| g.key.starts_with("lvm-")).map(|g| &g.key), Some(vg));
    // A disk's group lives on its disk, the volume group on both; each volume on its own.
    assert_eq!(
        (linux.groups[0].disks.as_slice(), linux.groups[1].disks.as_slice()),
        (&[DiskIndex(0)][..], &[DiskIndex(0), DiskIndex(1)][..])
    );
    assert_eq!(named(&linux, "boot").disks, [DiskIndex(0)]);
    // A volume's group is the one listing it.
    for (i, v) in linux.volumes.iter().enumerate() {
        assert!(
            linux.groups[v.group.0 as usize].volumes.contains(&fs_inspect::catalog::CatalogVolumeIndex(i as u32)),
            "{}",
            v.name
        );
    }
    // Every volume browses as the catalog says, its root ready to list.
    for v in &linux.volumes {
        let root = opened(&linux_set, v).unwrap();
        root.fs.stat(root.node, None).unwrap();
    }

    let fedora = catalog(&["guest/btrfs/fedora.fsbs"]);
    assert_eq!(names(&fedora), owned(&[("Disk 1", &["EFI", "boot", "fedora"])]));

    let zfs = catalog(&["guest/zfs/ubuntu-zfs.fsbs"]);
    assert_eq!(names(&zfs), owned(&[("Disk 1", &["EFI"]), ("rpool", &["rpool"])]));

    let mac = catalog(&["guest/apfs/macos.fsbs"]);
    // An encrypted volume is listed by its own name, why it cannot be read beside it.
    let vault = named(&mac, "Vault");
    assert_eq!(why(vault), Some(DiskProblem::Encrypted));
    let hd = named(&mac, "Macintosh HD");
    // The Data volume of the pair (the first of the container).
    assert!(hd.id.as_str().ends_with("-vol-0"), "an APFS volume's key holds its place: {}", hd.id.as_str());
    assert!(
        hd.id.as_str().bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
        "{}",
        hd.id.as_str()
    );
    // Every catalog volume's id finds its volume of the set (an APFS volume's: its container).
    let set = open(&["guest/apfs/macos.fsbs"]);
    for v in &set.catalog(None).unwrap().volumes {
        assert_eq!(set.find_volume(&v.id, None).unwrap(), v.volume, "{}", v.id);
    }
}

/// A volume's size is what its file system spans, known from opening it; an APFS volume's is
/// its container's, encrypted or not; a volume that does not open has none.
#[test]
fn a_volume_s_size_is_its_file_system_s() {
    for fixtures in [&["guest/linux/lvm-disk1.fsbs", "guest/linux/lvm-disk2.fsbs"][..], &["guest/apfs/macos.fsbs"]] {
        let set = open(fixtures);
        for v in &set.catalog(None).unwrap().volumes {
            let fs = set.open_volume(v.volume, None).unwrap().info().fs.size;
            assert!(fs > 0, "{}", v.name);
            assert_eq!(v.size, Some(fs), "{}", v.name);
        }
    }
    let mac = catalog(&["guest/apfs/macos.fsbs"]);
    assert_eq!(named(&mac, "Vault").size, named(&mac, "Macintosh HD").size);
    let member = catalog(&["zfs/linux/multi-a.fsbs"]);
    assert_eq!((why(&member.volumes[0]), member.volumes[0].size), (Some(DiskProblem::MembersMissing), None));
}

/// The names of [`Catalog::volumes`], in its order.
fn in_order(c: &Catalog) -> Vec<&str> {
    c.volumes.iter().map(|v| v.name.as_str()).collect()
}

#[test]
fn volumes_come_by_place() {
    let linux = catalog(&["guest/linux/lvm-disk1.fsbs", "guest/linux/lvm-disk2.fsbs"]);
    assert_eq!(in_order(&linux), ["EFI", "boot", "root", "home", "data"]);
    let groups: Vec<&str> = linux.volumes.iter().map(|v| linux.groups[v.group.0 as usize].name.as_str()).collect();
    assert_eq!(groups, ["Disk 1", "Disk 1", "vg0", "vg0", "vg0"]);
    let fedora = catalog(&["guest/btrfs/fedora.fsbs"]);
    assert_eq!(in_order(&fedora), ["EFI", "boot", "fedora"]);
    let zfs = catalog(&["guest/zfs/ubuntu-zfs.fsbs"]);
    assert_eq!(in_order(&zfs), ["EFI", "rpool"]);
    let mac = catalog(&["guest/apfs/macos.fsbs"]);
    assert_eq!(in_order(&mac), ["EFI", "Macintosh HD", "Macintosh HD (System)", "Preboot", "Recovery", "VM", "Vault"]);
}

/// Each volume a guest system mounts is at the one mount it is shown at; a catalog reads none of
/// the systems' configuration, which only the mounts read.
#[test]
fn mounts_are_where_the_guest_systems_show_each_volume() {
    let linux_os = MountBy::System(GuestOs::Linux);
    let at = |list: &[(&str, MountBy, &str)]| -> Vec<(String, MountBy, String)> {
        list.iter().map(|(n, by, at)| ((*n).to_owned(), *by, (*at).to_owned())).collect()
    };
    let linux_set = open(&["guest/linux/lvm-disk1.fsbs", "guest/linux/lvm-disk2.fsbs"]);
    let linux = linux_set.catalog(None).unwrap();
    assert_eq!(
        mounts(&linux_set, &linux),
        at(&[
            ("EFI", linux_os, "/boot/efi"),
            ("boot", linux_os, "/boot"),
            ("root", linux_os, "/"),
            ("home", linux_os, "/home"),
            ("data", linux_os, "/srv/my data"),
        ])
    );
    // Every system's files read: no problem (its swap holds none to read).
    assert_eq!(linux_set.mounts(None).unwrap().problems, []);
    let fedora_set = open(&["guest/btrfs/fedora.fsbs"]);
    let fedora = fedora_set.catalog(None).unwrap();
    // `/` is the btrfs subvolume `root`: a mount of any root of the volume counts.
    assert_eq!(
        mounts(&fedora_set, &fedora),
        at(&[("EFI", linux_os, "/boot/efi"), ("boot", linux_os, "/boot"), ("fedora", linux_os, "/")])
    );
    let zfs_set = open(&["guest/zfs/ubuntu-zfs.fsbs"]);
    let zfs = zfs_set.catalog(None).unwrap();
    assert_eq!(mounts(&zfs_set, &zfs), at(&[("EFI", linux_os, "/boot/efi"), ("rpool", linux_os, "/")]));
    // An APFS volume is at its own root's mount.
    let mac_set = open(&["guest/apfs/macos.fsbs"]);
    let mac = mac_set.catalog(None).unwrap();
    let mac_os = MountBy::System(GuestOs::MacOs);
    assert_eq!(
        mounts(&mac_set, &mac),
        at(&[("Macintosh HD", mac_os, "/System/Volumes/Data"), ("Macintosh HD (System)", mac_os, "/")])
    );

    // The catalog searched no guest system: the mounts' search reads after it.
    let stats = fs_inspect::IoStats::traced();
    let specs: Vec<DiskSpec> = ["guest/btrfs/fedora.fsbs"]
        .iter()
        .map(|f| DiskSpec::source(Arc::new(SparseSource::open(fs_inspect_testkit::fixture(f)))).raw())
        .collect();
    let set = DiskSet::open(&specs, &OpenOptions::default().with_io_stats(Some(stats.clone())), None).unwrap();
    set.catalog(None).unwrap();
    let before = stats.counts().reads;
    set.guest(None).unwrap();
    assert!(stats.counts().reads > before, "the fstab is read only for the guest");
}

/// A pool on two disks is one group by its name, its volume mounted where its dataset says
/// (which no system claims); one leg of the mirror is degraded and still opens;
/// a stripe's member alone is listed, its members missing.
#[test]
fn a_container_is_one_group_or_says_it_cannot_be_read() {
    let both_set = open(&["zfs/linux/mirror-a.fsbs", "zfs/linux/mirror-b.fsbs"]);
    let both = both_set.catalog(None).unwrap();
    let [pool] = both.groups.as_slice() else { panic!("{both:?}") };
    assert!(matches!(pool.of, GroupOf::Container { kind: ContainerKind::Zfs, .. }));
    assert!(pool.key.starts_with("zfs-"), "{}", pool.key);
    assert_eq!(pool.disks, [DiskIndex(0), DiskIndex(1)]);
    let [v] = both.volumes.as_slice() else { panic!("{both:?}") };
    assert_eq!((v.fs_kind, degraded(v), opened(&both_set, v).is_some()), (Some(FsKind::Zfs), false, true));
    assert_eq!(v.disks, [DiskIndex(0), DiskIndex(1)]);
    assert!(v.id.as_str().starts_with("zfs-"), "{}", v.id.as_str());
    assert_eq!(mounts(&both_set, &both), [("mpool".to_owned(), MountBy::Unclaimed, "/tmp/mnt/mpool".to_owned())]);

    let leg_set = open(&["zfs/linux/mirror-a.fsbs"]);
    let leg = leg_set.catalog(None).unwrap();
    let v = &leg.volumes[0];
    assert!(degraded(v) && opened(&leg_set, v).is_some());

    let member = catalog(&["zfs/linux/multi-a.fsbs"]);
    let v = &member.volumes[0];
    assert_eq!((why(v), v.fs_kind), (Some(DiskProblem::MembersMissing), Some(FsKind::Zfs)));
    assert!(!v.name.contains("unavailable"), "{}", v.name);
}

/// A disk the caller has no bytes of keeps its place: the disks after it keep their numbers,
/// and the catalog lists it with why.
#[test]
fn an_absent_disk_keeps_its_place() {
    let fedora = DiskSpec::source(Arc::new(SparseSource::open(fs_inspect_testkit::fixture("guest/btrfs/fedora.fsbs"))));
    let specs = [DiskSpec::absent(DiskProblem::DataMissing), DiskSpec::absent(DiskProblem::Unsupported), fedora.raw()];
    let set = DiskSet::open(&specs, &OpenOptions::default(), None).unwrap();
    let c = set.catalog(None).unwrap();
    assert_eq!((c.groups[0].name.as_str(), c.groups[0].key.as_str()), ("Disk 3", "disk-3"));
    assert_eq!((c.groups[0].of, c.groups[0].disks.as_slice()), (GroupOf::Disk(DiskIndex(2)), &[DiskIndex(2)][..]));
    let problems: Vec<_> = c.disks.iter().map(|d| d.problem).collect();
    assert_eq!(problems, [Some(DiskProblem::DataMissing), Some(DiskProblem::Unsupported), None]);
    assert!(matches!(set.disks()[0], fs_inspect::SetDisk::Unreadable(DiskProblem::DataMissing)));
    assert_eq!(set.partitions(fs_inspect::DiskIndex(1), None).unwrap().problem(), Some(DiskProblem::Unsupported));
    assert!(set.partitions(fs_inspect::DiskIndex(2), None).unwrap().partitions().is_some());
    // A set of no bytes at all is a set, and its catalog empty.
    let none = DiskSet::open(&[DiskSpec::absent(DiskProblem::Damaged)], &OpenOptions::default(), None).unwrap();
    let c = none.catalog(None).unwrap();
    assert!(c.volumes.is_empty() && c.groups.is_empty());
    assert_eq!(c.disks.iter().map(|d| d.problem).collect::<Vec<_>>(), [Some(DiskProblem::Damaged)]);
    assert!(DiskSet::open(&[], &OpenOptions::default(), None).unwrap().catalog(None).unwrap().disks.is_empty());
}

/// Cancelling the call stops the catalog.
#[test]
fn a_cancelled_catalog_fails() {
    let set = open(&["guest/linux/lvm-disk1.fsbs", "guest/linux/lvm-disk2.fsbs"]);
    let token = fs_inspect::CancelToken::new();
    token.cancel();
    let e = set.catalog(Some(&token)).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Cancelled);
}

/// A source whose reads of `[from, to)` fail: as a device's do, or as bytes it does not have.
#[derive(Debug)]
struct Failing {
    inner: Arc<SparseSource>,
    from: u64,
    to: u64,
    missing: bool,
    /// How many failing reads are left; past them the source reads (a device that came back).
    left: std::sync::atomic::AtomicU64,
}

impl BlockSource for Failing {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8], ctx: &ReadContext) -> Result<(), SourceError> {
        use std::sync::atomic::Ordering::Relaxed;
        if offset < self.to
            && offset + buf.len() as u64 > self.from
            && self.left.try_update(Relaxed, Relaxed, |n| n.checked_sub(1)).is_ok()
        {
            let why = std::io::Error::new(std::io::ErrorKind::TimedOut, "no answer");
            return Err(if self.missing {
                fs_inspect::io::SourceError::caused_by(fs_inspect::io::SourceErrorKind::DataMissing, why)
            } else {
                fs_inspect::io::SourceError::caused_by(fs_inspect::io::SourceErrorKind::Io, why)
            });
        }
        self.inner.read_exact_at(offset, buf, ctx)
    }
    fn size(&self) -> u64 {
        self.inner.size()
    }
}

fn failing(fixture: &str, from: u64, to: u64) -> DiskSet {
    with_source(fixture, from, to, false)
}

fn with_source(fixture: &str, from: u64, to: u64, missing: bool) -> DiskSet {
    let inner = SparseSource::open(fs_inspect_testkit::fixture(fixture));
    let src = Failing { inner, from, to, missing, left: u64::MAX.into() };
    DiskSet::open(&[DiskSpec::source(Arc::new(src)).raw()], &OpenOptions::default(), None).unwrap()
}

/// A disk whose image header does not read (its first bytes missing or damaged) is that disk's
/// problem: the set opens, the disk keeps its place with why and a diagnostic, the other disks
/// stand. A failing source still fails the open.
#[test]
fn a_disk_whose_image_does_not_read_is_that_disks_problem() {
    let header = |missing: bool, reads: u64| {
        let inner = SparseSource::open(fs_inspect_testkit::fixture("guest/linux/lvm-disk2.fsbs"));
        DiskSpec::source(Arc::new(Failing { inner, from: 0, to: 512, missing, left: reads.into() }))
    };
    let fedora =
        || DiskSpec::source(Arc::new(SparseSource::open(fs_inspect_testkit::fixture("guest/btrfs/fedora.fsbs"))));
    let set = DiskSet::open(&[fedora(), header(true, u64::MAX)], &OpenOptions::default(), None).unwrap();
    assert!(matches!(set.disks()[1], fs_inspect::SetDisk::Unreadable(DiskProblem::DataMissing)));
    let c = set.catalog(None).unwrap();
    assert_eq!(c.disks.iter().map(|d| d.problem).collect::<Vec<_>>(), [None, Some(DiskProblem::DataMissing)]);
    assert!(!c.volumes.is_empty());
    let d: Vec<_> = set.diagnostics().into_iter().filter(|x| x.code == fs_inspect::DiagCode::DiskUnreadable).collect();
    assert!(d.len() == 1 && d[0].disk == Some(DiskIndex(1)), "{d:?}");
    // One disk alone: the set opens, and says why.
    let one = DiskSet::open(&[header(true, u64::MAX)], &OpenOptions::default(), None).unwrap();
    assert!(one.diagnostics().iter().any(|x| x.code == fs_inspect::DiagCode::DiskUnreadable));
    // A device that fails is not the disk's: the open fails.
    let e = DiskSet::open(&[fedora(), header(false, u64::MAX)], &OpenOptions::default(), None).unwrap_err();
    assert_eq!(e.kind().scope(), Scope::Source);
}

/// The last volume of `fixture`'s only disk: its offset and length.
fn last_volume(fixture: &str) -> (u64, u64) {
    let last = open(&[fixture]).volumes(None).unwrap().last().map(|v| v.location);
    let Some(VolumeLocation::Device { device: DeviceRef::Disk(_), range }) = last else { panic!("{last:?}") };
    (range.offset, range.length)
}

/// Bytes the source does not have are damage to what they belong to: the catalog stands, the
/// other volumes in it.
#[test]
fn missing_data_leaves_out_only_what_it_belongs_to() {
    const FEDORA: &str = "guest/btrfs/fedora.fsbs";
    let all = catalog(&[FEDORA]);
    let all = in_order(&all);
    let (offset, length) = last_volume(FEDORA);
    let c = with_source(FEDORA, offset + 1024 * 1024, offset + length, true).catalog(None);
    let c = c.unwrap();
    // The root file system's bytes missing, it is listed so, by its partition (its label is in
    // those bytes).
    assert_eq!(in_order(&c), ["EFI", "boot", "Partition 3"], "of {all:?}");
    let root = named(&c, "Partition 3");
    assert_eq!(why(root), Some(DiskProblem::DataMissing));
    assert!(c.disks.iter().all(|d| d.problem.is_none()));
    // Its fstab is not known: the mounts say what of the guest systems could not be read.
    let set = with_source(FEDORA, offset + 1024 * 1024, offset + length, true);
    let problems = set.mounts(None).unwrap().problems;
    assert_eq!(problems, [MountsProblem::GuestUnread { volume: root.volume, why: DiskProblem::DataMissing }]);
    assert!(open(&[FEDORA]).mounts(None).unwrap().problems.is_empty());
    // The whole disk missing: none of its volumes is known, and the disk says why.
    let c = with_source(FEDORA, 0, u64::MAX, true).catalog(None).unwrap();
    assert!(in_order(&c).is_empty());
    let disks: Vec<_> = c.disks.iter().map(|d| d.problem).collect();
    assert_eq!(disks, [Some(DiskProblem::DataMissing)]);
}

/// A source that fails is an error, not a set with no volumes or fewer: what it hides is not
/// known to be absent: its partition table, or a volume's file system.
#[test]
fn a_failing_source_fails_the_catalog() {
    const FEDORA: &str = "guest/btrfs/fedora.fsbs";
    let e = failing(FEDORA, 0, u64::MAX).catalog(None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Io, "{e}");
    assert!(e.scope() != Scope::Unit, "{e}");

    let (offset, length) = last_volume(FEDORA);
    let e = failing(FEDORA, offset, offset + length).catalog(None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Io, "{e}");
    assert!(e.to_string().contains("partition table"), "{e}");
    // Past what probing the partition reads: the search for a container's metadata at its
    // end fails, under the same rule (a failed read is not an absent md superblock).
    let e = failing(FEDORA, offset + 1024 * 1024, offset + length).catalog(None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Io, "{e}");
    assert!(e.to_string().contains("container metadata"), "{e}");
    // Only the file system's own reads failing: opening it, for the catalog; the guest search
    // first, for the mounts.
    let set = failing(FEDORA, offset + 1024 * 1024, offset + length - 1024 * 1024);
    let e = set.catalog(None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Io, "{e}");
    assert!(e.to_string().contains("volume"), "{e}");
    let e = set.mounts(None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Io, "{e}");
    assert!(e.to_string().contains("guest systems"), "{e}");
}

/// A source's failure is not kept: once the source reads again, so does the set.
#[test]
fn a_source_failure_is_not_kept() {
    const FEDORA: &str = "guest/btrfs/fedora.fsbs";
    let all = catalog(&[FEDORA]);
    let (offset, length) = last_volume(FEDORA);
    // The whole disk, then only past what probing the last partition reads.
    for (from, to) in [(0, u64::MAX), (offset + 1024 * 1024, offset + length)] {
        let inner = SparseSource::open(fs_inspect_testkit::fixture(FEDORA));
        let src = Arc::new(Failing { inner, from, to, missing: false, left: u64::MAX.into() });
        let set = DiskSet::open(&[DiskSpec::source(src.clone()).raw()], &OpenOptions::default(), None).unwrap();
        assert_eq!(set.catalog(None).unwrap_err().kind(), ErrorKind::Io);
        // The device came back.
        src.left.store(0, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(in_order(&set.catalog(None).unwrap()), in_order(&all));
    }
}

/// Each volume's key, by its volume and root.
fn keys(c: &Catalog) -> Vec<(u32, String)> {
    let mut k: Vec<(u32, String)> = c.volumes.iter().map(|v| (v.volume.0, v.id.to_string())).collect();
    k.sort();
    k
}

/// A volume's key is made of what the disks record outside it: it stays when its bytes are
/// missing or its label damaged (which changes its name).
#[test]
fn keys_stay_whatever_can_be_read() {
    const FEDORA: &str = "guest/btrfs/fedora.fsbs";
    let all = catalog(&[FEDORA]);
    let (offset, length) = last_volume(FEDORA);
    // A chunk of the root file system missing.
    let missing = with_source(FEDORA, offset + 1024 * 1024, offset + length, true).catalog(None).unwrap();
    // Its superblock (and label) missing: what it holds is not known, it is listed all the same.
    let label = with_source(FEDORA, offset + 64 * 1024, offset + 68 * 1024, true).catalog(None).unwrap();
    for c in [&missing, &label] {
        assert_eq!(keys(c), keys(&all));
    }
    assert_ne!(in_order(&label), in_order(&all), "the names change");
    assert_eq!(why(named(&label, "Partition 3")), Some(DiskProblem::DataMissing));
}

/// A source whose blocks in `bad` are missing.
#[derive(Debug)]
struct Holes {
    inner: Arc<SparseSource>,
    bad: Vec<u64>,
}

impl BlockSource for Holes {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8], ctx: &ReadContext) -> Result<(), SourceError> {
        let end = offset + buf.len() as u64;
        if self.bad.iter().any(|&b| b < end && b + 4096 > offset) {
            let why = std::io::Error::other("not in the backup");
            return Err(SourceError::caused_by(fs_inspect::io::SourceErrorKind::DataMissing, why));
        }
        self.inner.read_exact_at(offset, buf, ctx)
    }
    fn size(&self) -> u64 {
        self.inner.size()
    }
}

/// An APFS volume whose superblock is missing (in every checkpoint) is still listed, by its
/// place in the container, why it cannot be read beside it; the container's other volumes read.
#[test]
fn an_apfs_volume_whose_superblock_is_missing_is_listed() {
    const MAC: &str = "guest/apfs/macos.fsbs";
    let inner = SparseSource::open(fs_inspect_testkit::fixture(MAC));
    // Every copy of the VM volume's superblock: an `APSB` object named `VM`.
    let mut bad = Vec::new();
    for (at, len) in inner.file().runs().collect::<Vec<_>>() {
        let mut b = vec![0; 4096];
        for block in (at.next_multiple_of(4096)..at + len).step_by(4096) {
            inner.read_exact_at(block, &mut b, NO_CONTEXT).unwrap();
            if &b[32..36] == b"APSB" && b[704..707] == *b"VM\0" {
                bad.push(block);
            }
        }
    }
    assert!(!bad.is_empty());
    let all_set = open(&[MAC]);
    let all = all_set.catalog(None).unwrap();
    let set = DiskSet::open(&[DiskSpec::source(Arc::new(Holes { inner, bad })).raw()], &OpenOptions::default(), None)
        .unwrap();
    let c = set.catalog(None).unwrap();
    assert_eq!(c.volumes.len(), all.volumes.len(), "{:?} of {:?}", in_order(&c), in_order(&all));
    assert_eq!(keys(&c), keys(&all), "the same keys");
    let vm = named(&all, "VM");
    let gone: Vec<_> = c.volumes.iter().filter(|v| why(v).is_some()).map(|v| (why(v), v.label.as_deref())).collect();
    assert_eq!(gone, [(Some(DiskProblem::DataMissing), None), (Some(DiskProblem::Encrypted), Some("Vault"))]);
    assert!(c.volumes.iter().all(|v| v.name != "VM"));
    let hd = named(&c, "Macintosh HD");
    let root = opened(&set, hd).unwrap();
    root.fs.stat(root.node, None).unwrap();
    assert!(opened(&all_set, vm).is_some());
    // Every volume browses as the catalog says, the damaged and encrypted ones too.
    for v in &c.volumes {
        opened(&set, v);
    }
}

/// The disk sets of the guest fixtures.
const GUESTS: [&[&str]; 5] = [
    &["guest/apfs/macos.fsbs"],
    &["guest/linux/lvm-disk1.fsbs", "guest/linux/lvm-disk2.fsbs"],
    &["guest/btrfs/fedora.fsbs"],
    &["guest/btrfs/opensuse.fsbs"],
    &["guest/zfs/ubuntu-zfs.fsbs"],
];

/// A set opens each volume once: the catalog browses the volumes the guest search opened, and
/// reads none of what their opening and browsing read again; opening a volume again is the same
/// volume, read already.
#[test]
fn a_catalog_reads_no_volume_the_guest_search_opened_again() {
    for fixtures in GUESTS {
        let stats = fs_inspect::IoStats::traced();
        let specs: Vec<DiskSpec> = fixtures
            .iter()
            .map(|f| DiskSpec::source(Arc::new(SparseSource::open(fs_inspect_testkit::fixture(f)))).raw())
            .collect();
        let set = DiskSet::open(&specs, &OpenOptions::default().with_io_stats(Some(stats.clone())), None).unwrap();
        let listed = {
            set.volumes(None).unwrap();
            stats.reads_traced().len()
        };
        set.guest(None).unwrap();
        let searched: std::collections::HashSet<(u64, u64)> =
            stats.reads_traced()[listed..].iter().map(|e| (e.offset, e.length)).collect();
        let before = stats.reads_traced().len();
        let c = set.catalog(None).unwrap();
        let again: Vec<_> = stats.reads_traced()[before..]
            .iter()
            .filter(|e| searched.contains(&(e.offset, e.length)))
            .map(|e| (e.offset, e.length))
            .collect();
        assert_eq!(again, [], "{fixtures:?}");

        // Browsing a volume of the catalog is the file system the catalog opened: nothing read.
        for v in c.volumes.iter().filter(|v| matches!(v.state, CatalogState::Readable { .. })) {
            // An id kept as text names the same volume.
            let id: CatalogVolumeId = v.id.as_str().parse().unwrap();
            let before = stats.counts().reads;
            let root = set.browse(&id, &BrowseOptions::default(), None).unwrap();
            assert_eq!(stats.counts().reads, before, "{fixtures:?} {}", v.name);
            assert_eq!(Some(root.fs_kind), v.fs_kind, "{fixtures:?} {}", v.name);
            root.fs.stat(root.node, None).unwrap();
        }
        // A volume of the set without a file system to browse (a swap) is not the catalog's.
        let ids: Vec<&str> = c.volumes.iter().map(|v| v.id.as_str()).collect();
        for v in set.volumes(None).unwrap().iter().filter(|v| !ids.iter().any(|id| id.starts_with(v.key.as_str()))) {
            let e = set.browse(&v.key.parse().unwrap(), &BrowseOptions::default(), None).map(|_| ()).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::NotFound, "{fixtures:?} {}: {e}", v.key);
        }
        let none = set.browse(&"no-such-volume".parse().unwrap(), &BrowseOptions::default(), None);
        assert_eq!(none.map(|_| ()).unwrap_err().kind(), ErrorKind::NotFound);
        // Neither does a place an APFS container lacks.
        if let Some(v) = c.volumes.iter().find(|v| v.fs_kind == Some(FsKind::Apfs)) {
            let container = v.id.as_str().rsplit_once("-vol-").unwrap().0;
            let missing = format!("{container}-vol-99").parse().unwrap();
            let e = set.browse(&missing, &BrowseOptions::default(), None).map(|_| ()).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::NotFound, "{e}");
        }
        for bad in ["", "Part-1", "part 1", "part/1"] {
            let e = bad.parse::<CatalogVolumeId>().unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidArgument, "{bad:?}");
        }
    }
}

/// The reads of the disks of a set: disk, offset, length.
type Reads = Arc<std::sync::Mutex<Vec<(usize, u64, u64)>>>;

/// A disk whose reads go to `reads`.
#[derive(Debug)]
struct Logged {
    inner: fs_inspect::DynSource,
    disk: usize,
    reads: Reads,
}

impl BlockSource for Logged {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8], ctx: &ReadContext) -> Result<(), SourceError> {
        self.reads.lock().unwrap().push((self.disk, offset, buf.len() as u64));
        self.inner.read_exact_at(offset, buf, ctx)
    }

    fn size(&self) -> u64 {
        self.inner.size()
    }
}

/// What opening a set, its guest search and its catalog read, of the guest fixtures and of a
/// volume of each file system: the reads, the distinct blocks among them, the bytes. A change
/// of what a catalog costs shows here.
#[test]
fn what_a_catalog_reads() {
    let sets: Vec<&[&str]> = GUESTS
        .into_iter()
        .chain([
            &["apfs/macos/gpt-mac.fsbs"][..],
            &["btrfs/linux/btrfs.fsbs"],
            &["ext/linux/ext4.fsbs"],
            &["ntfs/windows/ntfs-4k.fsbs"],
            &["refs/windows/ws2025.fsbs"],
            &["xfs/linux/xfs.fsbs"],
            &["zfs/linux/basic.fsbs"],
        ])
        .collect();
    let mut out = String::new();
    for fixtures in sets {
        let reads = Reads::default();
        let specs: Vec<DiskSpec> = fixtures
            .iter()
            .enumerate()
            .map(|(disk, f)| {
                let inner = Arc::new(SparseSource::open(fs_inspect_testkit::fixture(f)));
                DiskSpec::source(Arc::new(Logged { inner, disk, reads: reads.clone() })).raw()
            })
            .collect();
        let set = DiskSet::open(&specs, &OpenOptions::default(), None).unwrap();
        set.guest(None).unwrap();
        set.catalog(None).unwrap();
        let reads = reads.lock().unwrap();
        let distinct: std::collections::HashSet<_> = reads.iter().collect();
        let bytes: u64 = reads.iter().map(|r| r.2).sum();
        out.push_str(&format!(
            "{}: reads {} distinct {} bytes {bytes}\n",
            fixtures.join(" + "),
            reads.len(),
            distinct.len()
        ));
    }
    fs_inspect_testkit::golden::check(env!("CARGO_MANIFEST_DIR"), "catalog-reads", &out);
}
