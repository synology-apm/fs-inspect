//! Sources for tests (the `test-util` feature): failing reads on purpose, reads held at a gate.

use crate::ReadContext;
use crate::SourceError;
#[doc(hidden)]
pub use crate::stats::{CountingSource, IoCounts, IoStats};
use crate::{BlockSource, ByteRange, DynSource};
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// How a [`FaultySource`] fails a read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// As a structure pointing past the end of a truncated image does: damage (`Corrupt`).
    Damage,
    /// As a backup that lost the bytes does (`DataMissing`).
    Missing,
    /// As a failing device does: an I/O error of the source.
    Device,
    /// As a cancelled scan does.
    Cancel,
    /// The process aborts (a crash in the middle of a scan).
    Abort,
}

/// A source whose reads fail as [`Fault`] says: those over any byte of its bad ranges, and
/// every read after the first `n` when [`after`](Self::after) set `n`; only reads longer than
/// `min_len` bytes, when set (a gap that cannot be read through). Counts the reads made and
/// those that failed.
#[derive(Debug)]
pub struct FaultySource {
    inner: DynSource,
    bad: Vec<Range<u64>>,
    after: Option<u64>,
    fault: Fault,
    min_len: u64,
    reads: AtomicU64,
    hits: AtomicU64,
}

impl FaultySource {
    /// Reads over `bad` fail as damage.
    pub fn new(inner: DynSource, bad: Range<u64>) -> FaultySource {
        Self::with_fault(inner, bad, Fault::Damage)
    }

    /// Reads over `bad` are cancelled.
    pub fn cancelling(inner: DynSource, bad: Range<u64>) -> FaultySource {
        Self::with_fault(inner, bad, Fault::Cancel)
    }

    pub fn with_fault(inner: DynSource, bad: Range<u64>, fault: Fault) -> FaultySource {
        FaultySource {
            inner,
            bad: vec![bad],
            after: None,
            fault,
            min_len: 0,
            reads: AtomicU64::new(0),
            hits: AtomicU64::new(0),
        }
    }

    /// Every read after the first `n` fails.
    pub fn after(inner: DynSource, n: u64, fault: Fault) -> FaultySource {
        FaultySource { bad: Vec::new(), after: Some(n), ..Self::with_fault(inner, 0..0, fault) }
    }

    /// Reads over `bad` fail too.
    pub fn and(mut self, bad: Range<u64>) -> FaultySource {
        self.bad.push(bad);
        self
    }

    /// Only reads longer than `n` bytes fail.
    pub fn longer_than(mut self, n: u64) -> FaultySource {
        self.min_len = n;
        self
    }

    /// Reads made.
    pub fn reads(&self) -> u64 {
        self.reads.load(Relaxed)
    }

    /// Reads that failed.
    pub fn hits(&self) -> u64 {
        self.hits.load(Relaxed)
    }
}

impl BlockSource for FaultySource {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8], ctx: &ReadContext) -> Result<(), SourceError> {
        let n = self.reads.fetch_add(1, Relaxed);
        let (len, end) = (buf.len() as u64, offset.saturating_add(buf.len() as u64));
        let bad = self.after.is_some_and(|k| n >= k) || self.bad.iter().any(|b| b.start < end && offset < b.end);
        if len > self.min_len && bad {
            self.hits.fetch_add(1, Relaxed);
            return Err(match self.fault {
                Fault::Damage => SourceError::out_of_range(offset, buf.len(), 0),
                Fault::Missing => SourceError::new(
                    crate::SourceErrorKind::DataMissing,
                    format!("{} bytes at offset {offset} are missing: injected, not kept", buf.len()),
                ),
                Fault::Device => SourceError::os(offset, buf.len(), std::io::Error::other("injected fault")),
                Fault::Cancel => SourceError::cancelled(),
                Fault::Abort => {
                    eprintln!("FAULT INJECTED: abort at read {n} (offset {offset})");
                    std::process::abort();
                }
            });
        }
        self.inner.read_exact_at(offset, buf, ctx)
    }
    fn size(&self) -> u64 {
        self.inner.size()
    }
    fn alignment(&self) -> u32 {
        self.inner.alignment()
    }
    fn sector_size(&self) -> Option<u32> {
        self.inner.sector_size()
    }
    fn allocated_in(&self, range: ByteRange) -> Result<Option<Vec<ByteRange>>, SourceError> {
        self.inner.allocated_in(range)
    }
}

/// Tells whether reads were in flight together without timing them. Once [armed](Self::arm),
/// the first read a [`GateSource`] holds waits until `others` reads it counts have started since
/// arming (that read itself left out), or until [`PATIENCE`](Self::PATIENCE) passes; either way
/// the gate then opens for good, and [`met`](Self::met) tells which. Code that reads one read
/// after another never starts a counted read while a held one waits, so it fails; code that
/// keeps reads in flight together starts them and passes without waiting on a clock.
#[derive(Debug)]
pub struct Gate {
    others: usize,
    state: Mutex<GateState>,
    changed: Condvar,
}

#[derive(Debug, Default)]
struct GateState {
    armed: bool,
    counted: usize,
    /// Whether a held read met its count, once one waited.
    met: Option<bool>,
}

impl Gate {
    /// How long a held read waits before the gate gives up and opens.
    pub const PATIENCE: Duration = Duration::from_secs(5);

    /// A gate whose held read waits for `others` counted reads; reads pass until it is armed.
    pub fn new(others: usize) -> Arc<Gate> {
        Arc::new(Gate { others, state: Mutex::default(), changed: Condvar::new() })
    }

    /// Start holding and counting, from the next read on.
    pub fn arm(&self) {
        let mut s = self.lock();
        *s = GateState { armed: true, ..GateState::default() };
    }

    /// Whether the held read saw its `others` counted reads start; false when it gave up, or
    /// when no read was held.
    pub fn met(&self) -> bool {
        self.lock().met == Some(true)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, GateState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn pass(&self, held: bool, counted: bool) {
        let mut s = self.lock();
        if !s.armed {
            return;
        }
        if counted {
            s.counted += 1;
            self.changed.notify_all();
        }
        if !held || s.met.is_some() {
            return;
        }
        let want = self.others + usize::from(counted);
        let (mut s, wait) = self
            .changed
            .wait_timeout_while(s, Self::PATIENCE, |s| s.met.is_none() && s.counted < want)
            .unwrap_or_else(|e| e.into_inner());
        if s.met.is_none() {
            s.met = Some(!wait.timed_out());
            self.changed.notify_all();
        }
    }
}

/// A source whose reads over [held](Self::hold) ranges wait at a [`Gate`] and whose reads over
/// [counted](Self::count) ranges count at it; at a queue depth of 4, as a disk with round trips.
/// Logs the reads made through it.
#[derive(Debug)]
pub struct GateSource {
    inner: DynSource,
    gate: Arc<Gate>,
    held: Vec<Range<u64>>,
    counted: Vec<Range<u64>>,
    reads: Mutex<Vec<ByteRange>>,
}

impl GateSource {
    pub fn new(inner: DynSource, gate: Arc<Gate>) -> GateSource {
        GateSource { inner, gate, held: Vec::new(), counted: Vec::new(), reads: Mutex::default() }
    }

    /// Reads over any byte of `range` wait at the gate.
    pub fn hold(mut self, range: Range<u64>) -> GateSource {
        self.held.push(range);
        self
    }

    /// Reads over any byte of `range` count at the gate.
    pub fn count(mut self, range: Range<u64>) -> GateSource {
        self.counted.push(range);
        self
    }

    /// The reads made so far, in the order they started.
    pub fn reads(&self) -> Vec<ByteRange> {
        self.reads.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl BlockSource for GateSource {
    fn read_exact_at(&self, offset: u64, buf: &mut [u8], ctx: &ReadContext) -> Result<(), SourceError> {
        let end = offset.saturating_add(buf.len() as u64);
        let over = |rs: &[Range<u64>]| rs.iter().any(|r| r.start < end && offset < r.end);
        self.reads.lock().unwrap_or_else(|e| e.into_inner()).push(ByteRange::new(offset, buf.len() as u64));
        self.gate.pass(over(&self.held), over(&self.counted));
        self.inner.read_exact_at(offset, buf, ctx)
    }
    fn size(&self) -> u64 {
        self.inner.size()
    }
    fn queue_depth(&self) -> Option<std::num::NonZeroUsize> {
        std::num::NonZeroUsize::new(4)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::MemSource;
    use crate::NO_CONTEXT;
    use std::sync::Arc;

    #[test]
    fn a_gate_meets_when_a_counted_read_starts_beside_the_held_one() {
        let gate = Gate::new(1);
        let mem = Arc::new(MemSource::new(vec![0u8; 4096])) as DynSource;
        let s = GateSource::new(mem, gate.clone()).hold(0..1024).count(1024..4096);
        let mut b = [0u8; 16];
        // Unarmed, nothing waits.
        s.read_exact_at(0, &mut b, NO_CONTEXT).unwrap();
        gate.arm();
        std::thread::scope(|t| {
            t.spawn(|| s.read_exact_at(0, &mut [0u8; 16], NO_CONTEXT).unwrap());
            t.spawn(|| s.read_exact_at(2048, &mut [0u8; 16], NO_CONTEXT).unwrap());
        });
        assert!(gate.met());
        assert_eq!(s.reads().len(), 3);
    }

    #[test]
    fn reads_fail_as_configured() {
        let mem = || Arc::new(MemSource::new(vec![0u8; 4096])) as DynSource;
        let mut b = [0u8; 16];
        let s = FaultySource::after(mem(), 2, Fault::Device);
        assert!(s.read_exact_at(0, &mut b, NO_CONTEXT).is_ok() && s.read_exact_at(16, &mut b, NO_CONTEXT).is_ok());
        assert!(
            matches!(s.read_exact_at(32, &mut b, NO_CONTEXT), Err(e) if e.source_error::<std::io::Error>().is_some())
        );
        assert_eq!((s.reads(), s.hits()), (3, 1));
        let s = FaultySource::with_fault(mem(), 100..101, Fault::Device);
        assert!(s.read_exact_at(0, &mut b, NO_CONTEXT).is_ok() && s.read_exact_at(101, &mut b, NO_CONTEXT).is_ok());
        assert!(s.read_exact_at(96, &mut b, NO_CONTEXT).is_err());
        let s = FaultySource::new(mem(), 100..101).longer_than(16);
        assert!(s.read_exact_at(96, &mut b, NO_CONTEXT).is_ok());
        assert!(
            matches!(s.read_exact_at(96, &mut [0u8; 32], NO_CONTEXT), Err(e) if e.source_error::<crate::error::OutOfRange>().is_some())
        );
    }
}
