//! The names of a set's disks, containers and volumes, worked out on a plain description of
//! the set ([`SetFacts`]) rather than on the set itself (the rules are in the
//! [module docs](super)).

use std::collections::HashMap;

use crate::device::PartitionType;
use crate::set::ContainerKind;
use fs_inspect_core::FsKind;

/// How a container of `kind` without a name is called.
fn fallback(kind: ContainerKind) -> &'static str {
    match kind {
        ContainerKind::Lvm => "LVM",
        ContainerKind::Md => "md",
        ContainerKind::Ldm => "LDM",
        ContainerKind::Zfs => "ZFS",
        _ => "container",
    }
}

/// A set's disks and containers.
#[derive(Debug, Clone, Default)]
pub(crate) struct SetFacts {
    /// The disks, by their place among the caller's (from 0).
    pub disks: Vec<DiskFacts>,
    pub containers: Vec<ContainerFacts>,
}

/// One disk.
#[derive(Debug, Clone, Default)]
pub(crate) struct DiskFacts {
    /// The volumes that are its own (its partitions, or itself).
    pub volumes: Vec<VolumeFacts>,
}

/// One container (volume group, array, disk group, pool).
#[derive(Debug, Clone)]
pub(crate) struct ContainerFacts {
    pub kind: ContainerKind,
    /// Its name as stored (an md array's with its `host:` prefix).
    pub name: String,
    pub volumes: Vec<VolumeFacts>,
}

/// One volume.
#[derive(Debug, Clone, Default)]
pub(crate) struct VolumeFacts {
    /// Its key ([`VolumeEntry::key`](crate::VolumeEntry::key)): unique in the set.
    pub key: String,
    /// Its file system, if one was recognised.
    pub fs: Option<FsKind>,
    /// The file system's label.
    pub label: Option<String>,
    /// The partition it is, if it is one.
    pub partition: Option<PartitionFacts>,
    /// The name of the logical volume it is, if it is a whole one (LVM, LDM).
    pub logical_volume: Option<String>,
    /// Its APFS volume group and role, for an APFS volume.
    pub apfs: Option<ApfsFacts>,
}

/// A partition's place, GPT name and type.
#[derive(Debug, Clone)]
pub(crate) struct PartitionFacts {
    /// Its number as Linux counts it (`sda5`: 5).
    pub number: u32,
    /// Its GPT name.
    pub name: Option<String>,
    /// What its type says it holds.
    pub kind: PartitionType,
}

/// An APFS volume's role in its volume group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApfsRole {
    System,
    Data,
    Other,
}

/// An APFS volume's group and role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ApfsFacts {
    /// Its volume group's id: a System and a Data volume of one install share it.
    pub group: Option<u128>,
    pub role: ApfsRole,
}

/// Where a volume is: its disk's or container's place, and its own in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VolumeAt {
    pub group: GroupAt,
    pub index: usize,
}

/// A disk or container, by its place in [`SetFacts`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum GroupAt {
    Disk(usize),
    Container(usize),
}

/// The names of a set's disks and containers, in [`SetFacts`]' order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SetNames {
    pub disks: Vec<GroupNames>,
    pub containers: Vec<GroupNames>,
}

/// A disk's or container's name, and its volumes'.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GroupNames {
    pub name: String,
    pub volumes: Vec<VolumeName>,
}

/// A volume's name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VolumeName {
    pub name: String,
}

/// GPT partition names that partitioning tools give by default: they say nothing about the
/// volume. `EFI System Partition` is not one: it does.
const TOOL_DEFAULTS: &[&str] = &[
    "Basic data partition",
    "Microsoft basic data",
    "Microsoft reserved partition",
    "Linux filesystem",
    "Linux filesystem data",
    "Linux LVM",
    "Linux RAID",
    "Linux swap",
    "Linux x86-64 root (/)",
    "Linux ARM64 root (/)",
    "Linux x86 root (/)",
    "Linux /home",
    "Linux /srv",
    "Apple APFS",
    "Apple HFS/HFS+",
    "primary",
    "logical",
];

/// The names of `facts`' disks, containers and volumes.
pub(crate) fn name_set(facts: &SetFacts) -> SetNames {
    let disks = facts
        .disks
        .iter()
        .enumerate()
        .map(|(n, d)| GroupNames { name: format!("Disk {}", n + 1), volumes: name_volumes(&d.volumes) })
        .collect();
    let containers = facts
        .containers
        .iter()
        .enumerate()
        .map(|(i, c)| GroupNames { name: container_name(facts, i), volumes: name_volumes(&c.volumes) })
        .collect();
    SetNames { disks, containers }
}

/// Container `i`'s name: its own, or `{KIND} {n}` among its kind.
fn container_name(facts: &SetFacts, i: usize) -> String {
    let c = &facts.containers[i];
    let own = match c.kind {
        ContainerKind::Md => c.name.rsplit_once(':').map_or(c.name.as_str(), |(_, n)| n),
        _ => c.name.as_str(),
    };
    let own = own.trim();
    if !own.is_empty() {
        return own.to_owned();
    }
    let n = facts.containers[..=i].iter().filter(|o| o.kind == c.kind).count();
    format!("{} {n}", fallback(c.kind))
}

/// The names of `volumes`, one group's.
fn name_volumes(volumes: &[VolumeFacts]) -> Vec<VolumeName> {
    volumes
        .iter()
        .map(|v| VolumeName { name: if v.fs == Some(FsKind::Apfs) { apfs_name(volumes, v) } else { base_name(v) } })
        .collect()
}

/// `v`'s name, unless an APFS volume's ([`apfs_name`]).
fn base_name(v: &VolumeFacts) -> String {
    if let Some(lv) = present(v.logical_volume.as_deref()) {
        return lv.to_owned();
    }
    if let Some(label) = present(v.label.as_deref()) {
        return label.to_owned();
    }
    match &v.partition {
        Some(p) => match present(p.name.as_deref()).filter(|n| !is_tool_default(n)) {
            Some(name) => name.to_owned(),
            None => type_name(p.kind).map_or_else(|| format!("Partition {}", p.number), str::to_owned),
        },
        None => "Volume".to_owned(),
    }
}

/// The name a partition's type gives it, for the types that say what the partition is for.
fn type_name(kind: PartitionType) -> Option<&'static str> {
    match kind {
        PartitionType::EfiSystem => Some("EFI System Partition"),
        PartitionType::WindowsRecovery => Some("Recovery"),
        _ => None,
    }
}

/// `s` trimmed, unless that leaves nothing.
fn present(s: Option<&str>) -> Option<&str> {
    s.map(str::trim).filter(|s| !s.is_empty())
}

/// Whether `name` is a partitioning tool's default name.
fn is_tool_default(name: &str) -> bool {
    TOOL_DEFAULTS.iter().any(|d| d.eq_ignore_ascii_case(name))
}

/// APFS volume `v`'s name among `volumes` (its group's): the Data volume of a System and Data
/// pair takes the System volume's name, which becomes `{name} (System)`; any other keeps its
/// own.
fn apfs_name(volumes: &[VolumeFacts], v: &VolumeFacts) -> String {
    let own = |v: &VolumeFacts| present(v.label.as_deref()).unwrap_or("Volume").to_owned();
    let Some(apfs) = v.apfs else {
        return own(v);
    };
    let partner = |role: ApfsRole| {
        apfs.group.and_then(|group| {
            volumes
                .iter()
                .find(|o| o.fs == Some(FsKind::Apfs) && o.apfs == Some(ApfsFacts { group: Some(group), role }))
        })
    };
    match apfs.role {
        ApfsRole::System if partner(ApfsRole::Data).is_some() => format!("{} (System)", own(v)),
        ApfsRole::Data => partner(ApfsRole::System).map_or_else(|| own(v), own),
        _ => own(v),
    }
}

/// `names` made unique in the set, without regard to case (the rules are in the
/// [module docs](super)): volumes named alike each add where they are; those still alike (at
/// the same place: a disk given twice) add their key, which is unique.
pub(crate) fn make_unique(facts: &SetFacts, names: &mut SetNames) {
    let all = volume_order(facts);
    for pass in [Suffix::Place, Suffix::Key] {
        let mut alike: HashMap<String, usize> = HashMap::new();
        for at in &all {
            *alike.entry(volume_name(names, *at).name.to_lowercase()).or_default() += 1;
        }
        for at in &all {
            if alike.get(&volume_name(names, *at).name.to_lowercase()).copied().unwrap_or(0) < 2 {
                continue;
            }
            let suffix = match pass {
                Suffix::Place => place_text(facts, names, *at),
                Suffix::Key => volume_facts(facts, *at).map(|v| v.key.clone()).unwrap_or_default(),
            };
            let n = volume_name(names, *at);
            n.name = format!("{} ({suffix})", n.name);
        }
    }
}

/// What a name adds to tell it from names alike.
#[derive(Debug, Clone, Copy)]
enum Suffix {
    Place,
    Key,
}

/// Every volume of `facts`, in a catalog's [`volumes`](super::Catalog::volumes) order: the
/// disks' first, then the containers', each group's by place in it.
pub(crate) fn volume_order(facts: &SetFacts) -> Vec<VolumeAt> {
    let disks = facts.disks.iter().enumerate().map(|(d, f)| (GroupAt::Disk(d), f.volumes.len()));
    let containers = facts.containers.iter().enumerate().map(|(c, f)| (GroupAt::Container(c), f.volumes.len()));
    disks.chain(containers).flat_map(|(group, n)| (0..n).map(move |index| VolumeAt { group, index })).collect()
}

/// The facts of the volume at `at`.
fn volume_facts(facts: &SetFacts, at: VolumeAt) -> Option<&VolumeFacts> {
    match at.group {
        GroupAt::Disk(d) => facts.disks.get(d)?.volumes.get(at.index),
        GroupAt::Container(c) => facts.containers.get(c)?.volumes.get(at.index),
    }
}

/// The name of the volume at `at`.
fn volume_name(names: &mut SetNames, at: VolumeAt) -> &mut VolumeName {
    let group = match at.group {
        GroupAt::Disk(d) => &mut names.disks[d],
        GroupAt::Container(c) => &mut names.containers[c],
    };
    &mut group.volumes[at.index]
}

/// Where the volume at `at` is, for telling it from volumes named alike: its group and its
/// partition's number (`Disk 1, Partition 4`, `vg0`).
fn place_text(facts: &SetFacts, names: &SetNames, at: VolumeAt) -> String {
    let (group, volumes) = match at.group {
        GroupAt::Disk(d) => (&names.disks[d].name, &facts.disks[d].volumes),
        GroupAt::Container(c) => (&names.containers[c].name, &facts.containers[c].volumes),
    };
    match volumes.get(at.index).and_then(|v| v.partition.as_ref()) {
        Some(p) => format!("{group}, Partition {}", p.number),
        None => group.clone(),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
