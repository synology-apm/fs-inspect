//! How the guest OS names its volumes, read from its own files: the Windows drive letters in the
//! SYSTEM registry hive, and the Linux mount points in `/etc/fstab`.
//!
//! | module | reads |
//! |---|---|
//! | [`regf`] | registry hive files: keys by path, their values |
//! | [`mounted_devices`] | the drive letters of `MountedDevices` in a SYSTEM hive |
//! | [`fstab`] | `/etc/fstab` |
//!
//! Pure parsing: the fstab of bytes the caller has read, a hive through the caller's
//! [`ConfigFile`], read only where a lookup reaches. No I/O of its own, no OS calls and no
//! `unsafe`. Damaged input is an error (or, in an fstab, a skipped line), never a panic.
#![forbid(unsafe_code)]
#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

pub mod fstab;
pub mod mounted_devices;
pub mod regf;

use fs_inspect_core::{Error, Result};

/// A guest file a parser reads at offsets: a hive is read cell by cell, not whole.
pub trait ConfigFile: Send + Sync {
    /// The file's size in bytes.
    fn size(&self) -> u64;
    /// Exactly `buf.len()` bytes from `offset`, which a parser keeps within [`size`](Self::size).
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()>;
}

/// Bytes held in memory.
impl<T: AsRef<[u8]> + Send + Sync + ?Sized> ConfigFile for &T {
    fn size(&self) -> u64 {
        self.as_ref().len() as u64
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let bytes = self.as_ref();
        let src = usize::try_from(offset)
            .ok()
            .and_then(|o| bytes.get(o..o.checked_add(buf.len())?))
            .ok_or_else(|| Error::corrupt(format_args!("{} bytes at {offset} past the end", buf.len())))?;
        buf.copy_from_slice(src);
        Ok(())
    }
}
