//! A value read once from a volume and kept, with the error that settles it.

use crate::{Error, ErrorKind, Result};
use std::sync::{Mutex, OnceLock};

/// Whether `e` says something of the volume itself, so the same read fails the same way
/// again: not a source failing or refusing, a cancel, or content its provider may yet supply.
pub fn is_lasting(e: &Error) -> bool {
    match e.kind() {
        ErrorKind::Io
        | ErrorKind::PermissionDenied
        | ErrorKind::NoSpace
        | ErrorKind::Cancelled
        | ErrorKind::ContentUnavailable => false,
        ErrorKind::InvalidArgument
        | ErrorKind::Format
        | ErrorKind::Corrupt
        | ErrorKind::Unsupported
        | ErrorKind::NotFound
        | ErrorKind::Limit
        | ErrorKind::IsADirectory
        | ErrorKind::Unavailable
        | ErrorKind::DataMissing => true,
    }
}

/// A value computed by its first successful call and kept, or the error that call failed with
/// when it [is lasting](is_lasting). Any other error is returned and not kept: the next call
/// computes again. One call computes at a time; the others wait for it, then take what it
/// kept or compute in turn.
#[derive(Debug)]
pub struct Settled<T> {
    kept: OnceLock<Result<T>>,
    computing: Mutex<()>,
}

impl<T> Settled<T> {
    /// Nothing kept yet.
    pub const fn new() -> Self {
        Settled { kept: OnceLock::new(), computing: Mutex::new(()) }
    }

    /// The kept value or error, else what `f` gives.
    pub fn get_or_try_init(&self, f: impl FnOnce() -> Result<T>) -> Result<&T> {
        if let Some(r) = self.kept.get() {
            return r.as_ref().map_err(Clone::clone);
        }
        let _computing = self.computing.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(r) = self.kept.get() {
            return r.as_ref().map_err(Clone::clone);
        }
        match f() {
            Err(e) if !is_lasting(&e) => Err(e),
            r => self.kept.get_or_init(|| r).as_ref().map_err(Clone::clone),
        }
    }
}

/// A copy with what this one keeps, if anything.
impl<T: Clone> Clone for Settled<T> {
    fn clone(&self) -> Self {
        Settled { kept: self.kept.clone(), computing: Mutex::new(()) }
    }
}

impl<T> Default for Settled<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Settled with `value` from the start.
impl<T> From<T> for Settled<T> {
    fn from(value: T) -> Self {
        Settled { kept: OnceLock::from(Ok(value)), computing: Mutex::new(()) }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn concurrent_first_calls_compute_once() {
        let s = Settled::<u32>::new();
        let runs = std::sync::atomic::AtomicU32::new(0);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let got = s.get_or_try_init(|| {
                        runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(20));
                        Ok(5)
                    });
                    assert_eq!(got, Ok(&5));
                });
            }
        });
        assert_eq!(runs.into_inner(), 1);
    }

    #[test]
    fn a_cancel_is_not_kept_and_damage_is() {
        let s = Settled::<u32>::new();
        assert!(s.get_or_try_init(|| Err(Error::cancelled())).unwrap_err().is_cancelled());
        assert_eq!(s.get_or_try_init(|| Err(Error::io("gone"))).unwrap_err().kind(), ErrorKind::Io);
        assert_eq!(s.get_or_try_init(|| Ok(7)), Ok(&7));
        assert_eq!(s.get_or_try_init(|| Ok(8)), Ok(&7));

        let s = Settled::<u32>::new();
        assert_eq!(s.get_or_try_init(|| Err(Error::corrupt("bad"))).unwrap_err().kind(), ErrorKind::Corrupt);
        assert_eq!(s.get_or_try_init(|| Ok(1)).unwrap_err().kind(), ErrorKind::Corrupt);

        assert_eq!(Settled::from(3).get_or_try_init(|| Ok(4)), Ok(&3));
    }
}
