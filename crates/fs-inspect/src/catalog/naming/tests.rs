#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use super::*;

fn volume(fs: FsKind, label: Option<&str>) -> VolumeFacts {
    VolumeFacts { fs: Some(fs), label: label.map(str::to_owned), ..VolumeFacts::default() }
}

fn partition(mut v: VolumeFacts, number: u32, name: Option<&str>) -> VolumeFacts {
    v.partition = Some(PartitionFacts { number, name: name.map(str::to_owned), kind: PartitionType::Other });
    v
}

fn typed(mut v: VolumeFacts, kind: PartitionType) -> VolumeFacts {
    if let Some(p) = &mut v.partition {
        p.kind = kind;
    }
    v
}

fn apfs(label: &str, group: Option<u128>, role: ApfsRole) -> VolumeFacts {
    VolumeFacts { apfs: Some(ApfsFacts { group, role }), ..volume(FsKind::Apfs, Some(label)) }
}

fn container(kind: ContainerKind, name: &str, volumes: Vec<VolumeFacts>) -> ContainerFacts {
    ContainerFacts { kind, name: name.to_owned(), volumes }
}

/// One disk holding `volumes`.
fn one_disk(volumes: Vec<VolumeFacts>) -> SetFacts {
    SetFacts { disks: vec![DiskFacts { volumes }], containers: Vec::new() }
}

fn volume_names(g: &GroupNames) -> Vec<&str> {
    g.volumes.iter().map(|v| v.name.as_str()).collect()
}

#[test]
fn disks_are_numbered_from_one() {
    let facts = SetFacts { disks: vec![DiskFacts::default(), DiskFacts::default()], ..SetFacts::default() };
    let names = name_set(&facts);
    let disks: Vec<&str> = names.disks.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(disks, ["Disk 1", "Disk 2"]);
    assert!(names.containers.is_empty());
}

#[test]
fn containers_go_by_their_own_names_or_kind_and_number() {
    let facts = SetFacts {
        containers: vec![
            container(ContainerKind::Lvm, "ubuntu-vg", Vec::new()),
            container(ContainerKind::Md, "myhost:md0", Vec::new()),
            container(ContainerKind::Md, "md1", Vec::new()),
            container(ContainerKind::Ldm, "WIN-0-Dg0", Vec::new()),
            container(ContainerKind::Zfs, "rpool", Vec::new()),
            container(ContainerKind::Lvm, " ", Vec::new()),
            container(ContainerKind::Md, "", Vec::new()),
            container(ContainerKind::Lvm, "", Vec::new()),
            container(ContainerKind::Ldm, "", Vec::new()),
            container(ContainerKind::Zfs, "", Vec::new()),
            container(ContainerKind::Md, "host:", Vec::new()),
        ],
        ..SetFacts::default()
    };
    let names = name_set(&facts);
    let containers: Vec<&str> = names.containers.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        containers,
        [
            "ubuntu-vg",
            "md0",
            "md1",
            "WIN-0-Dg0",
            "rpool",
            // n counts the containers of that kind so far.
            "LVM 2",
            "md 3",
            "LVM 3",
            "LDM 2",
            "ZFS 2",
            "md 4",
        ]
    );
}

#[test]
fn a_logical_volume_goes_by_its_name_first() {
    let lv = |name: &str| VolumeFacts { logical_volume: Some(name.to_owned()), ..volume(FsKind::Ext4, Some("label")) };
    let facts = SetFacts {
        containers: vec![
            container(ContainerKind::Lvm, "vg", vec![lv("home"), lv("")]),
            // An md array's volume goes by the label and partition rules.
            container(
                ContainerKind::Md,
                "md0",
                vec![volume(FsKind::Ext4, None), partition(volume(FsKind::Xfs, None), 1, None)],
            ),
        ],
        ..SetFacts::default()
    };
    let names = name_set(&facts);
    assert_eq!(volume_names(&names.containers[0]), ["home", "label"]);
    assert_eq!(volume_names(&names.containers[1]), ["Volume", "Partition 1"]);
}

#[test]
fn a_label_then_a_gpt_name_then_the_partition_number() {
    let facts = one_disk(vec![
        partition(volume(FsKind::Ext4, Some("  backups  ")), 1, Some("Linux filesystem")),
        partition(volume(FsKind::Fat32, None), 2, Some("EFI System Partition")),
        partition(volume(FsKind::Ext4, Some(" ")), 3, Some("Linux filesystem")),
        partition(volume(FsKind::Ntfs, None), 4, Some("Basic data partition")),
        partition(volume(FsKind::Ext4, None), 5, Some("scratch")),
        partition(volume(FsKind::Xfs, None), 6, Some("LINUX X86-64 ROOT (/)")),
        partition(volume(FsKind::Ext4, None), 7, Some("primary")),
        partition(volume(FsKind::LinuxSwap, None), 8, Some("Linux swap")),
        partition(volume(FsKind::Ext4, None), 9, None),
        volume(FsKind::Ext4, None),
    ]);
    let names = name_set(&facts);
    assert_eq!(
        volume_names(&names.disks[0]),
        [
            "backups",
            "EFI System Partition",
            "Partition 3",
            "Partition 4",
            "scratch",
            "Partition 6",
            "Partition 7",
            "Partition 8",
            "Partition 9",
            "Volume",
        ]
    );
}

#[test]
fn a_partition_type_names_a_partition_without_a_label_or_name() {
    let facts = one_disk(vec![
        typed(partition(volume(FsKind::Fat32, None), 1, None), PartitionType::EfiSystem),
        typed(partition(volume(FsKind::Ntfs, None), 4, None), PartitionType::WindowsRecovery),
        typed(partition(volume(FsKind::Ntfs, Some("WinRE")), 5, None), PartitionType::WindowsRecovery),
        typed(partition(volume(FsKind::Ntfs, None), 6, Some("Basic data partition")), PartitionType::WindowsRecovery),
        typed(partition(volume(FsKind::Ext4, None), 7, None), PartitionType::LinuxFs),
    ]);
    assert_eq!(
        volume_names(&name_set(&facts).disks[0]),
        ["EFI System Partition", "Recovery", "WinRE", "Recovery", "Partition 7"]
    );
}

#[test]
fn an_apfs_pair_reads_as_finder_shows_it() {
    let facts = one_disk(vec![
        apfs("Macintosh HD", Some(7), ApfsRole::System),
        apfs("Macintosh HD - Data", Some(7), ApfsRole::Data),
        apfs("Preboot", None, ApfsRole::Other),
        apfs("Recovery", None, ApfsRole::Other),
        apfs("VM", None, ApfsRole::Other),
    ]);
    let names = name_set(&facts);
    assert_eq!(volume_names(&names.disks[0]), ["Macintosh HD (System)", "Macintosh HD", "Preboot", "Recovery", "VM"]);
}

#[test]
fn two_macos_installs_keep_their_pairs_apart() {
    let facts = one_disk(vec![
        apfs("Macintosh HD", Some(1), ApfsRole::System),
        apfs("Macintosh HD - Data", Some(1), ApfsRole::Data),
        apfs("Beta", Some(2), ApfsRole::System),
        apfs("Beta - Data", Some(2), ApfsRole::Data),
    ]);
    assert_eq!(
        volume_names(&name_set(&facts).disks[0]),
        ["Macintosh HD (System)", "Macintosh HD", "Beta (System)", "Beta"]
    );
}

#[test]
fn an_apfs_volume_without_its_partner_keeps_its_own_name() {
    let facts = one_disk(vec![
        apfs("Old - Data", Some(3), ApfsRole::Data),
        apfs("Lonely", Some(4), ApfsRole::System),
        apfs("Data", None, ApfsRole::Data),
        VolumeFacts { apfs: None, ..volume(FsKind::Apfs, None) },
    ]);
    assert_eq!(volume_names(&name_set(&facts).disks[0]), ["Old - Data", "Lonely", "Data", "Volume"]);
}

/// The names of `facts`' volumes made unique, in the catalog's order.
fn unique(facts: &SetFacts) -> Vec<String> {
    let mut names = name_set(facts);
    make_unique(facts, &mut names);
    volume_order(facts)
        .into_iter()
        .map(|at| match at.group {
            GroupAt::Disk(d) => names.disks[d].volumes[at.index].name.clone(),
            GroupAt::Container(c) => names.containers[c].volumes[at.index].name.clone(),
        })
        .collect()
}

#[test]
fn volumes_named_alike_add_where_they_are() {
    let recovery = |n| typed(partition(volume(FsKind::Ntfs, None), n, None), PartitionType::WindowsRecovery);
    let facts = SetFacts {
        disks: vec![
            DiskFacts { volumes: vec![recovery(4), partition(volume(FsKind::Ntfs, Some("Windows")), 3, None)] },
            DiskFacts { volumes: vec![recovery(1), volume(FsKind::Ntfs, Some("recovery"))] },
        ],
        containers: vec![container(ContainerKind::Lvm, "vg0", vec![volume(FsKind::Ext4, Some("Recovery"))])],
    };
    assert_eq!(
        unique(&facts),
        [
            "Recovery (Disk 1, Partition 4)",
            "Windows",
            "Recovery (Disk 2, Partition 1)",
            "recovery (Disk 2)",
            "Recovery (vg0)",
        ]
    );
}

#[test]
fn volumes_still_alike_add_their_key() {
    let data = |key: &str| VolumeFacts { key: key.to_owned(), ..volume(FsKind::Ntfs, Some("Data")) };
    let facts = one_disk(vec![data("disk0-100000"), data("disk0-100000-dup2")]);
    assert_eq!(unique(&facts), ["Data (Disk 1) (disk0-100000)", "Data (Disk 1) (disk0-100000-dup2)"]);
}

#[test]
fn a_name_is_the_text_as_stored() {
    let facts = one_disk(vec![
        volume(FsKind::Ntfs, Some("a/b: c*?")),
        volume(FsKind::Ext4, Some("con")),
        volume(FsKind::Ext4, Some("trailing. ")),
    ]);
    assert_eq!(unique(&facts), ["a/b: c*?", "con", "trailing."]);
}

#[test]
fn a_volume_without_a_file_system_still_has_a_name() {
    let facts = one_disk(vec![
        VolumeFacts::default(),
        partition(VolumeFacts::default(), 1, Some("Microsoft reserved partition")),
    ]);
    assert_eq!(volume_names(&name_set(&facts).disks[0]), ["Volume", "Partition 1"]);
}

#[test]
fn naming_is_deterministic() {
    let facts = one_disk(vec![partition(volume(FsKind::Ntfs, None), 2, None), apfs("x", Some(1), ApfsRole::Data)]);
    assert_eq!(name_set(&facts), name_set(&facts));
    assert_eq!(volume_names(&name_set(&facts).disks[0]), ["Partition 2", "x"]);
}

/// Volumes come by place: the disks' first, then the containers', each group's in order, whatever
/// names them.
#[test]
fn volumes_come_by_place() {
    let facts = SetFacts {
        disks: vec![DiskFacts {
            volumes: vec![
                typed(partition(volume(FsKind::Fat32, None), 1, None), PartitionType::EfiSystem),
                partition(volume(FsKind::Ext4, None), 2, None),
            ],
        }],
        containers: vec![container(
            ContainerKind::Lvm,
            "fedora",
            vec![
                VolumeFacts { logical_volume: Some("home".into()), ..volume(FsKind::Xfs, None) },
                VolumeFacts { logical_volume: Some("root".into()), ..volume(FsKind::Xfs, None) },
            ],
        )],
    };
    assert_eq!(unique(&facts), ["EFI System Partition", "Partition 2", "home", "root"]);
}

#[test]
fn volumes_alike_keep_their_disks_order() {
    let facts = SetFacts {
        disks: vec![
            DiskFacts { volumes: vec![volume(FsKind::Ntfs, Some("Backup"))] },
            DiskFacts { volumes: vec![volume(FsKind::Ntfs, Some("backup")), volume(FsKind::Ntfs, Some("Backup"))] },
        ],
        ..SetFacts::default()
    };
    let order = volume_order(&facts);
    let at = |d, index| VolumeAt { group: GroupAt::Disk(d), index };
    assert_eq!(order, [at(0, 0), at(1, 0), at(1, 1)]);
}
