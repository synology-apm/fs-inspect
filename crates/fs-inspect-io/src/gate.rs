//! [`CallGate`]: at most a set number of calls in flight at once.

use std::num::NonZeroUsize;
use std::sync::{Condvar, Mutex, PoisonError};

/// At most [`limit`](Self::limit) calls in flight at once: a counting semaphore. A source
/// whose reader must never see more than its [`queue_depth`](crate::BlockSource::queue_depth)
/// calls at a time (a caller's functions behind a C API) enters it around each call.
#[derive(Debug)]
pub struct CallGate {
    limit: NonZeroUsize,
    busy: Mutex<usize>,
    freed: Condvar,
}

/// One call in flight through a [`CallGate`], let go when dropped.
#[derive(Debug)]
pub struct CallPass<'a>(&'a CallGate);

impl CallGate {
    pub fn new(limit: NonZeroUsize) -> CallGate {
        CallGate { limit, busy: Mutex::new(0), freed: Condvar::new() }
    }

    /// The most calls in flight at once.
    pub fn limit(&self) -> NonZeroUsize {
        self.limit
    }

    /// Waits until fewer than [`limit`](Self::limit) calls are in flight, then counts this one
    /// until the pass is dropped.
    pub fn enter(&self) -> CallPass<'_> {
        let mut busy = self.busy.lock().unwrap_or_else(PoisonError::into_inner);
        while *busy >= self.limit.get() {
            busy = self.freed.wait(busy).unwrap_or_else(PoisonError::into_inner);
        }
        *busy += 1;
        CallPass(self)
    }
}

impl Drop for CallPass<'_> {
    fn drop(&mut self) {
        let mut busy = self.0.busy.lock().unwrap_or_else(PoisonError::into_inner);
        *busy -= 1;
        self.0.freed.notify_one();
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn no_more_calls_than_the_limit_are_in_flight() {
        let gate = CallGate::new(NonZeroUsize::MIN.saturating_add(1));
        let (now, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..50 {
                        let _pass = gate.enter();
                        let n = now.fetch_add(1, Ordering::SeqCst) + 1;
                        most.fetch_max(n, Ordering::SeqCst);
                        std::thread::yield_now();
                        now.fetch_sub(1, Ordering::SeqCst);
                    }
                });
            }
        });
        assert!(most.load(Ordering::SeqCst) <= 2);
        assert_eq!(gate.limit().get(), 2);
    }
}
