//! A volume's two readings: as it is on disk, and as its file system's recovery leaves it (a
//! crash-consistent snapshot's log replayed in memory, nothing written). See
//! [`Volume::state`](crate::Volume::state).
//!
//! The rule (docs/design/overview.md, "Recovery"): bytes as they are, meaning as recovered. What is
//! read and copied is the volume's bytes ([`volume_source`](crate::unstable::volume_source)); which
//! of them are used and which files exist is what recovery leaves: the map counts used what either
//! reading uses and zero what both read as zero, browsing reads the recovered files; change
//! tracking dates the bytes as they are on disk (principle 5).
//!
//! [`Instances`] keeps a volume's instances: the one opened with it, on disk, which serves the
//! set's checksum policy ([`OpenOptions::checksums`](crate::OpenOptions::checksums)); one for
//! the other policy, opened when asked for; and the same over the replay, which is made once.

use fs_inspect_core::{
    ChecksumPolicy, Checksums, Consistency, Driver, DriverContext, Error, Filesystem, Relaxer, Replayed, Result,
};
use fs_inspect_io::DynSource;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

pub use fs_inspect_core::ReplaySummary;
pub use fs_inspect_core::store::StoreKind;

fs_inspect_io::tagged_enum! {
    /// Whether a volume's metadata is final, and what was done when it was not
    /// ([`Volume::state`](crate::Volume::state)).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum VolumeState ("volume state") kind VolumeStateKind {
        /// Consistent on disk: nothing to replay.
        Clean = 1 => "clean",
        /// Inconsistent on disk (a crash-consistent snapshot); its log was replayed in memory, and
        /// the map and browsing read what recovery leaves.
        Recovered(ReplaySummary) = 2 => "recovered",
        /// Inconsistent on disk (`why`) and read as it is, with the file system's conservative
        /// rules: `allocation_covered` tells whether the map still includes everything recovery
        /// would allocate (otherwise a block allocated only in the log may be reported unused).
        Inconsistent { why: String, allocation_covered: bool, not_replayed: NotReplayed } = 3 => "inconsistent",
        /// The file system keeps no clean / dirty state this library reads, or it could not be read
        /// (`why`).
        Unknown(String) = 4 => "unknown",
    }
}

impl VolumeState {
    /// Whether the volume is consistent on disk ([`Clean`](Self::Clean)).
    pub fn is_consistent(&self) -> bool {
        matches!(self, VolumeState::Clean)
    }
}

fs_inspect_io::tagged_enum! {
    /// Why an inconsistent volume's log was not replayed ([`VolumeState::Inconsistent`]).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum NotReplayed ("not replayed reason") kind NotReplayedKind {
        /// The caller turned replay off ([`OpenOptions::replay`](crate::OpenOptions::replay)).
        Disabled = 1 => "disabled",
        /// This file system's log is not replayed by this library (FAT's dirty flag, ReFS).
        Unsupported = 2 => "unsupported",
        /// The replay failed with `error`: a log this library cannot replay exactly, damaged, or no
        /// room to keep it ([`NoSpace`](crate::ErrorKind::NoSpace),
        /// [`Limit`](crate::ErrorKind::Limit)).
        Failed { error: Error } = 3 => "failed",
    }
}

/// Which reading of a volume an instance gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum View {
    OnDisk,
    Recovered,
}

/// The outcome of a volume's replay, kept once made (a cancel is not: it is tried again).
#[derive(Debug, Clone)]
pub(crate) enum Recovery {
    /// Consistent on disk, or a state not known: nothing to replay.
    NotNeeded,
    Done(Arc<dyn Replayed>),
    NotReplayed(NotReplayed),
}

impl Recovery {
    pub(crate) fn replayed(&self) -> Option<&Arc<dyn Replayed>> {
        match self {
            Recovery::Done(r) => Some(r),
            _ => None,
        }
    }
}

/// How a volume's file system was opened: to open it again with other checks or over a replay.
#[derive(Clone)]
pub(crate) struct Opener {
    pub(crate) driver: &'static Driver,
    pub(crate) ctx: DriverContext,
}

/// A volume's instances (see the [module](self)).
///
/// The one opened with the volume ([`shared`](Self::shared)) is opened verifying and serves
/// the readers of the set's policy ([`get`](Self::get)); a reader of the other policy gets an
/// instance of its own, so a verifying one never meets what was read unchecked. For a trusting
/// set, `shared` reads its state and its replay verifying, then relaxes, before it serves a
/// reader.
pub(crate) struct Instances {
    shared: Arc<dyn Filesystem>,
    /// `None`: a raw volume (one instance for everything).
    opener: Option<Opener>,
    /// Whether to replay ([`OpenOptions::replay`](crate::OpenOptions::replay)).
    replay: bool,
    /// The policy whose readers `shared` serves.
    serves: Checksums,
    /// Relaxes `shared`'s policy: `Some` when it serves [`Checksums::Trust`].
    relaxer: Option<Relaxer>,
    /// `shared`'s consistency, read once, verifying.
    consistency: fs_inspect_core::settled::Settled<Consistency>,
    recovery: Mutex<Option<Recovery>>,
    opened: Mutex<HashMap<(View, Checksums), Arc<dyn Filesystem>>>,
}

impl std::fmt::Debug for Instances {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Instances").field("shared", &self.shared.info().kind).finish_non_exhaustive()
    }
}

impl Instances {
    /// `shared` opened by `opener` (`None` for a raw volume) verifying: with a relaxable policy
    /// and its [`Relaxer`] to serve trusting readers ([`ChecksumPolicy::relaxable`]), else with
    /// [`Checksums::Verify`] for good.
    pub(crate) fn new(shared: Arc<dyn Filesystem>, opener: Option<(Opener, Option<Relaxer>)>, replay: bool) -> Self {
        let (opener, relaxer) = opener.map_or((None, None), |(o, r)| (Some(o), r));
        Instances {
            shared,
            opener,
            replay,
            serves: if relaxer.is_some() { Checksums::Trust } else { Checksums::Verify },
            relaxer,
            consistency: fs_inspect_core::settled::Settled::new(),
            recovery: Mutex::new(None),
            opened: Mutex::default(),
        }
    }

    /// The instance opened with the volume, for what reads the same under either policy (what
    /// the file system says of itself, its free counters).
    pub(crate) fn shared(&self) -> &Arc<dyn Filesystem> {
        &self.shared
    }

    /// Whether the volume's metadata is consistent on disk, read once, verifying.
    pub(crate) fn consistency(&self) -> Result<Consistency> {
        self.consistency.get_or_try_init(|| self.shared.consistency()).cloned()
    }

    /// The volume's replay, made the first time (see [`Recovery`]), verifying: `shared` relaxes
    /// only once it is made ([`get`](Self::get)).
    pub(crate) fn recovery(&self) -> Result<Recovery> {
        let mut kept = self.recovery.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(r) = &*kept {
            return Ok(r.clone());
        }
        let r = match self.consistency()? {
            Consistency::Inconsistent { .. } if !self.replay => Recovery::NotReplayed(NotReplayed::Disabled),
            Consistency::Inconsistent { .. } => {
                let started = std::time::Instant::now();
                match tracing::debug_span!("fs.replay").in_scope(|| self.shared.replay()) {
                    None => Recovery::NotReplayed(NotReplayed::Unsupported),
                    Some(Ok(r)) => {
                        tracing::debug!(summary = ?r.summary(), elapsed = ?started.elapsed(), "log replayed in memory");
                        Recovery::Done(r)
                    }
                    Some(Err(e)) if e.is_cancelled() => return Err(e),
                    Some(Err(e)) => {
                        tracing::debug!(error = %e, "log not replayed; the volume is read as on disk");
                        Recovery::NotReplayed(NotReplayed::Failed { error: e })
                    }
                }
            }
            _ => Recovery::NotNeeded,
        };
        *kept = Some(r.clone());
        Ok(r)
    }

    /// Why replays were kept in memory rather than in scratch files, when they were.
    pub(crate) fn scratch_fell_back(&self) -> Option<String> {
        self.opener.as_ref()?.ctx.scratch.fell_back().map(str::to_owned)
    }

    /// The state [`Volume::state`](crate::Volume::state) reports.
    pub(crate) fn state(&self) -> Result<VolumeState> {
        Ok(match self.consistency()? {
            Consistency::Clean => VolumeState::Clean,
            Consistency::Inconsistent { why, allocation_covered, .. } => match self.recovery()? {
                Recovery::Done(r) => VolumeState::Recovered(r.summary()),
                Recovery::NotReplayed(not_replayed) => {
                    VolumeState::Inconsistent { why, allocation_covered, not_replayed }
                }
                Recovery::NotNeeded => {
                    VolumeState::Inconsistent { why, allocation_covered, not_replayed: NotReplayed::Unsupported }
                }
            },
            Consistency::Unknown(why) => VolumeState::Unknown(why),
            // A state added later reads as not known.
            other => VolumeState::Unknown(format!("{other:?}")),
        })
    }

    /// The instance that reads `view` with `checksums`: `shared` for the policy it serves, else
    /// one opened from `source` the first time. The recovered view of a volume not replayed is
    /// its on-disk one, and a driver without checksums to skip ([`Driver::validates`]) reads
    /// the same with either policy.
    pub(crate) fn get(&self, source: &DynSource, view: View, checksums: Checksums) -> Result<Arc<dyn Filesystem>> {
        let Some(o) = &self.opener else { return Ok(self.shared.clone()) };
        let checksums = if o.driver.validates { checksums } else { self.serves };
        let replayed = match view {
            View::Recovered => self.recovery()?.replayed().cloned(),
            View::OnDisk => None,
        };
        if replayed.is_none() && checksums == self.serves {
            if let Some(r) = &self.relaxer {
                // The state and the replay are read verifying before `shared` trusts.
                self.recovery()?;
                r.relax();
            }
            return Ok(self.shared.clone());
        }
        let view = if replayed.is_some() { View::Recovered } else { View::OnDisk };
        if let Some(fs) = self.opened.lock().unwrap_or_else(PoisonError::into_inner).get(&(view, checksums)) {
            return Ok(fs.clone());
        }
        let ctx = DriverContext { checksums: ChecksumPolicy::new(checksums), ..o.ctx.clone() };
        let fs =
            tracing::debug_span!("fs.open.again", ?view, ?checksums).in_scope(|| open(o, source, &ctx, replayed))?;
        let mut opened = self.opened.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(opened.entry((view, checksums)).or_insert(fs).clone())
    }

    /// An instance of `view` opened again from `source` with `checksums` and `findings` (a
    /// verification's: not kept). `None`: a raw volume.
    pub(crate) fn reopen(
        &self,
        source: &DynSource,
        view: View,
        checksums: Checksums,
        findings: Option<Arc<dyn fs_inspect_core::FindingSink>>,
    ) -> Result<Option<Arc<dyn Filesystem>>> {
        let Some(o) = &self.opener else { return Ok(None) };
        let replayed = match view {
            View::Recovered => self.recovery()?.replayed().cloned(),
            View::OnDisk => None,
        };
        let ctx = DriverContext { checksums: ChecksumPolicy::new(checksums), findings, ..o.ctx.clone() };
        open(o, source, &ctx, replayed).map(Some)
    }
}

fn open(
    o: &Opener,
    source: &DynSource,
    ctx: &DriverContext,
    replayed: Option<Arc<dyn Replayed>>,
) -> Result<Arc<dyn Filesystem>> {
    match replayed {
        Some(r) => fs_inspect_core::fs::open_recovered(o.driver.open, source.clone(), ctx, r),
        None => (o.driver.open)(source.clone(), ctx),
    }
}
