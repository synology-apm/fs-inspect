"""The catalog: groups and volume names from what the disks hold (the same goldens as the Rust
tests of the catalog), what each volume holds, and where the guest systems mount them."""

from __future__ import annotations

import pickle

import pytest

import fs_inspect as fi

from .conftest import MemSource, disks, fixture_disk, fixture_image


def names(c: fi.Catalog) -> list[tuple[str, list[str]]]:
    return [(g.name, [c.volumes[i].name for i in g.volumes]) for g in c.groups]


def named(c: fi.Catalog, name: str) -> fi.CatalogVolume:
    [v] = [v for v in c.volumes if v.name == name]
    return v


def readable(d: fi.DiskSet, v: fi.CatalogVolume) -> fi.CatalogRoot:
    """``v``'s file system and root, browsed by its id."""
    assert isinstance(v.state, fi.CatalogState.Readable), v.state
    assert v.state.kind is fi.CatalogStateKind.READABLE
    return d.browse(v.id)


def why(v: fi.CatalogVolume) -> fi.DiskProblem:
    match v.state:
        case fi.CatalogState.Unreadable(why):
            return why
    raise AssertionError(v.state)


def readability(v: fi.CatalogVolume) -> fi.Readability:
    match v.state:
        case fi.CatalogState.Readable(readability):
            return readability
    raise AssertionError(v.state)


def test_volumes_are_named_from_what_the_disks_hold() -> None:
    with disks("guest/linux/lvm-disk1.fsbs", "guest/linux/lvm-disk2.fsbs") as d:
        c = d.catalog()
    assert names(c) == [("Disk 1", ["EFI", "boot"]), ("vg0", ["root", "home", "data"])]
    disk, vg = c.groups
    assert pickle.loads(pickle.dumps(c.groups)) == c.groups, "results pickle"
    assert disk.of.kind is fi.GroupOfKind.DISK
    assert (disk.key, disk.disks) == ("disk-1", [0])
    match disk.of:
        case fi.GroupOf.Disk(0):
            pass
        case other:
            pytest.fail(f"the first group is disk 0, not {other}")
    assert vg.of.kind is fi.GroupOfKind.CONTAINER and vg.disks == [0, 1]
    match vg.of:
        case fi.GroupOf.Container(fi.ContainerKind.LVM, 0):
            pass
        case wrong:
            pytest.fail(f"the second group is LVM container 0, not {wrong}")
    root = named(c, "root")
    assert c.groups[root.group].key == vg.key
    assert root.fs_kind is fi.FsKind.EXT4, "enum members"
    assert readability(root) is fi.Readability.FULL
    assert root.id.startswith("lv-")
    assert named(c, "boot").disks == [0]
    assert [k.problem for k in c.disks] == [None, None]


def test_an_absent_disk_keeps_its_place() -> None:
    specs = [
        fi.DiskSpec.absent(fi.DiskProblem.DATA_MISSING),
        fi.DiskSpec.absent(fi.DiskProblem.UNSUPPORTED),
        fixture_disk("guest/btrfs/fedora.fsbs"),
    ]
    with fi.DiskSet.open(specs) as d:
        c = d.catalog()
        listed = d.disks
        assert d.disks == listed, "a device takes no part in a value's =="
        table = d.partitions(0)
        assert table.kind is fi.PartitionTableKind.UNREADABLE
        assert isinstance(table, fi.PartitionTable.Unreadable)
        assert table.problem is fi.DiskProblem.DATA_MISSING
    [g] = c.groups
    assert g.of.kind is fi.GroupOfKind.DISK
    assert (g.name, g.key, g.disks) == ("Disk 3", "disk-3", [2])
    assert isinstance(g.of, fi.GroupOf.Disk) and g.of.disk == 2
    problems = [k.problem for k in c.disks]
    assert problems == [fi.DiskProblem.DATA_MISSING, fi.DiskProblem.UNSUPPORTED, None]
    assert [(type(k), k.problem) for k in listed[:2] if isinstance(k, fi.SetDisk.Unreadable)] == [
        (fi.SetDisk.Unreadable, fi.DiskProblem.DATA_MISSING),
        (fi.SetDisk.Unreadable, fi.DiskProblem.UNSUPPORTED),
    ]
    assert listed[2].kind is fi.SetDiskKind.PRESENT
    assert isinstance(listed[2], fi.SetDisk.Present) and listed[2].device.info().size > 0
    with pytest.raises(fi.InvalidArgumentError):
        fi.DiskSpec.absent("gone")  # type: ignore[arg-type]


def test_a_container_group_is_keyed_by_its_uuid_whatever_its_name() -> None:
    with disks("guest/linux/lvm-disk1.fsbs", "guest/linux/lvm-disk2.fsbs") as d:
        [_, vg] = d.catalog().groups
        [info] = [c for c in d.containers() if c.kind is fi.ContainerKind.LVM]
    assert vg.key == f"lvm-{info.uuid.lower()}"
    with disks("guest/linux/lvm-disk2.fsbs", "guest/linux/lvm-disk1.fsbs") as d:
        assert d.catalog().groups[1].key == vg.key, "the same however the disks are given"


def test_a_volume_browses_by_its_id_and_its_file_system_outlives_its_set() -> None:
    with disks("guest/linux/lvm-disk1.fsbs", "guest/linux/lvm-disk2.fsbs") as d:
        v = d.catalog().volumes[0]
        # Its size is what its file system spans.
        assert v.size == d.open_volume(v.volume).info.fs.size > 0
        root = readable(d, v)
        with pytest.raises(fi.NotFoundError):
            d.browse("no-such-volume")
        with pytest.raises(fi.InvalidArgumentError):
            d.browse("Not An Id")
    assert root.fs.stat(root.node).kind is fi.NodeKind.DIR


@pytest.mark.parametrize(
    ("fixtures", "expected"),
    [
        (
            ["guest/btrfs/fedora.fsbs"],
            [("Disk 1", ["EFI", "boot", "fedora"])],
        ),
        (
            ["guest/zfs/ubuntu-zfs.fsbs"],
            [("Disk 1", ["EFI"]), ("rpool", ["rpool"])],
        ),
    ],
)
def test_linux_guests(fixtures: list[str], expected: list[tuple[str, list[str]]]) -> None:
    with disks(*fixtures) as d:
        assert names(d.catalog()) == expected


def test_a_volume_that_cannot_be_read_keeps_its_name_and_says_why() -> None:
    with disks("guest/apfs/macos.fsbs") as d:
        c = d.catalog()
        vault = named(c, "Vault")
    assert [v.name for v in c.volumes] == [
        "EFI",
        "Macintosh HD",
        "Macintosh HD (System)",
        "Preboot",
        "Recovery",
        "VM",
        "Vault",
    ]
    assert (why(vault), vault.fs_kind) == (fi.DiskProblem.ENCRYPTED, fi.FsKind.APFS)
    # An APFS volume's size is its container's, encrypted or not.
    assert vault.size is not None and vault.size == named(c, "Macintosh HD").size
    with disks("zfs/linux/multi-a.fsbs") as d:
        [member] = d.catalog().volumes
        assert (why(member), member.size) == (fi.DiskProblem.MEMBERS_MISSING, None)
        with pytest.raises(fi.UnavailableError):
            d.browse(member.id)
    with disks("zfs/linux/mirror-a.fsbs") as d:
        [leg] = d.catalog().volumes
    assert (readability(leg), leg.name) == (fi.Readability.DEGRADED, "mpool")


class Holes(MemSource):
    """Has no bytes in `[start, end)`."""

    def __init__(self, data: bytes, start: int, end: int) -> None:
        super().__init__(data)
        self.start, self.end = start, end

    def read_into(self, offset: int, buf: memoryview, context: object, /) -> int:
        if offset < self.end and offset + len(buf) > self.start:
            raise fi.DataMissingError(f"no bytes at {offset}")
        return super().read_into(offset, buf, context)


def test_what_of_the_guest_systems_cannot_be_read_is_a_mounts_problem() -> None:
    data, _ = fixture_image("guest/btrfs/fedora.fsbs")
    with disks("guest/btrfs/fedora.fsbs") as d:
        table = d.partitions(0)
        assert isinstance(table, fi.PartitionTable.Read)
        last = table.partitions[-1]
    src = Holes(bytes(data), last.range.offset + (1 << 20), last.range.end)
    with fi.DiskSet.open([fi.DiskSpec.source(src).raw()]) as d:
        c = d.catalog()
        m = d.mounts()
    # The root file system's bytes missing, it is named by its partition, and its fstab is not
    # known: the mounts say why.
    assert [v.name for v in c.volumes] == ["EFI", "boot", "Partition 3"]
    root = named(c, "Partition 3")
    assert why(root) is fi.DiskProblem.DATA_MISSING
    assert m.mounts == []
    [problem] = m.problems
    assert problem.kind is fi.MountsProblemKind.GUEST_UNREAD
    assert isinstance(problem, fi.MountsProblem.GuestUnread)
    assert (problem.volume, problem.why) == (root.volume, fi.DiskProblem.DATA_MISSING)


def test_volumes_come_by_place() -> None:
    with disks("guest/linux/lvm-disk1.fsbs", "guest/linux/lvm-disk2.fsbs") as d:
        c = d.catalog()
    assert [(c.groups[v.group].name, v.name) for v in c.volumes] == [
        ("Disk 1", "EFI"),
        ("Disk 1", "boot"),
        ("vg0", "root"),
        ("vg0", "home"),
        ("vg0", "data"),
    ]


def test_mounts_are_where_the_guest_systems_show_each_volume() -> None:
    with disks("guest/linux/lvm-disk1.fsbs", "guest/linux/lvm-disk2.fsbs") as d:
        c = d.catalog()
        m = d.mounts()
    by_id = {v.id: v.name for v in c.volumes}
    assert [(by_id[x.volume], str(x.at)) for x in m.mounts] == [
        ("EFI", "/boot/efi"),
        ("boot", "/boot"),
        ("root", "/"),
        ("home", "/home"),
        ("data", "/srv/my data"),
    ]
    assert all(isinstance(x.by, fi.MountBy.System) and x.by.os is fi.GuestOs.LINUX for x in m.mounts)
    assert m.problems == []
    assert pickle.loads(pickle.dumps(m)) == m, "results pickle"
    with disks("zfs/linux/mirror-a.fsbs") as d:
        [leg] = d.catalog().volumes
        [mount] = d.mounts().mounts
    assert (mount.volume, str(mount.at), mount.by.kind) == (leg.id, "/tmp/mnt/mpool", fi.MountByKind.UNCLAIMED)


def test_a_browsed_root_says_its_file_system() -> None:
    with disks("guest/apfs/macos.fsbs") as d:
        data = named(d.catalog(), "Macintosh HD")
        assert d.browse(data.id).fs_kind is fi.FsKind.APFS


def test_the_guest_systems_and_their_mounts() -> None:
    with disks("guest/linux/lvm-disk1.fsbs", "guest/linux/lvm-disk2.fsbs") as d:
        g = d.guest()
        volumes = d.volumes()
        [vg] = d.containers()
        found = d.find_volume("vg0/root")
    assert [s.os for s in g.systems] == [fi.GuestOs.LINUX]
    assert {"/", "/boot", "/boot/efi", "/home", "/srv/my data"} <= {str(m.at) for m in g.mounts}
    assert all(m.system == 0 for m in g.mounts)
    assert (vg.kind, vg.name) == (fi.ContainerKind.LVM, "vg0")
    assert {"root", "home", "data"} <= {lv.name for lv in vg.lvs}
    assert all(v.readability == fi.Readability.FULL for v in volumes)
    assert any(v.index == found for v in volumes)


def test_a_closed_set_says_so() -> None:
    d = disks("guest/btrfs/fedora.fsbs")
    d.close()
    with pytest.raises(fi.InvalidArgumentError, match="closed"):
        d.volumes()
