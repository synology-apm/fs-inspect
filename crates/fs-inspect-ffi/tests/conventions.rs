//! The argument conventions every entry point shares, through the C ABI on a raw disk of zeros:
//! a NULL required pointer, a string that is not UTF-8 and a struct too small are
//! `FS_INSPECT_E_INVALID_ARGUMENT`, the message naming the argument; a struct is read and
//! written as far as the caller's `struct_size` says, whether the caller's header is older or
//! newer than the library's; NULL frees nothing.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code
#![allow(unsafe_code)]

use fs_inspect_ffi::*;
use std::ffi::{CStr, CString, c_char};
use std::ptr;

fn last_error() -> String {
    // SAFETY: the library's thread-local message, NUL terminated.
    unsafe { CStr::from_ptr(fs_inspect_last_error_message()) }.to_string_lossy().into_owned()
}

/// A raw disk of 1 MiB of zeros.
fn zero_disk() -> tempfile::NamedTempFile {
    let f = tempfile::NamedTempFile::new().unwrap();
    f.as_file().set_len(1 << 20).unwrap();
    f
}

/// `fs_inspect_disks_open` of the one place `paths`, raw, with `opts`: its status and set.
fn open(paths: &[*const c_char], opts: *const FsInspectOpenOptions) -> (i32, *mut FsInspectDisks) {
    let spec = FsInspectDiskSpec {
        paths: paths.as_ptr(),
        path_count: paths.len(),
        flags: FS_INSPECT_DISK_FLAG_RAW,
        ..sized()
    };
    let mut disks = ptr::null_mut();
    let status = fs_inspect_disks_open(&spec, 1, opts, &mut disks, ptr::null());
    (status, disks)
}

fn path_of(f: &tempfile::NamedTempFile) -> CString {
    CString::new(f.path().to_str().unwrap()).unwrap()
}

const DISK: FsInspectDeviceRef = FsInspectDeviceRef { kind: FS_INSPECT_DEVICE_DISK, disk: 0, container: 0, lv: 0 };

/// The options of a caller built against the first header of `fs_inspect_open_options`: the
/// fields it lacks are not read (they are zero, the defaults), and a `struct_size` below that
/// first version is refused.
#[test]
fn a_caller_of_an_older_minor_version() {
    let disk = zero_disk();
    let path = path_of(&disk);
    let min = <FsInspectOpenOptions as SizedStruct>::MIN_SIZE;
    assert!(min < size_of::<FsInspectOpenOptions>(), "checksums came after the first version");
    // `checksums` holds a code no enum value has: past the caller's struct_size, it is not read.
    let old = FsInspectOpenOptions { struct_size: min, checksums: 9999, ..sized() };
    let (status, disks) = open(&[path.as_ptr()], &old);
    assert_eq!(status, FS_INSPECT_OK, "{}", last_error());
    fs_inspect_disks_free(disks);
    let current = FsInspectOpenOptions { struct_size: size_of::<FsInspectOpenOptions>(), ..old };
    assert_eq!(open(&[path.as_ptr()], &current).0, FS_INSPECT_E_INVALID_ARGUMENT);
    assert!(last_error().contains("opts.checksums"), "{}", last_error());
    // A struct_size below the first version's (0: not set) is refused before anything is read.
    let unset = FsInspectOpenOptions { struct_size: 0, ..sized() };
    assert_eq!(open(&[path.as_ptr()], &unset).0, FS_INSPECT_E_INVALID_ARGUMENT);
    assert_eq!(last_error(), format!("opts->struct_size is 0, below {min}: set it to sizeof the struct"));
}

/// A struct of a caller built against a newer header, larger than the library's: the library
/// reads and writes only what it has, and the result's `struct_size` says how much it wrote.
#[test]
fn a_caller_of_a_newer_minor_version() {
    let disk = zero_disk();
    let path = path_of(&disk);
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Newer<T> {
        known: T,
        added: [u8; 16],
    }
    let opts = Newer {
        known: FsInspectOpenOptions { struct_size: size_of::<Newer<FsInspectOpenOptions>>(), ..sized() },
        added: [0xAB; 16],
    };
    let (status, disks) = open(&[path.as_ptr()], &raw const opts.known);
    assert_eq!(status, FS_INSPECT_OK, "{}", last_error());

    let mut info = Newer { known: sized::<FsInspectDeviceInfo>(), added: [0xAB; 16] };
    info.known.struct_size = size_of::<Newer<FsInspectDeviceInfo>>();
    assert_eq!(fs_inspect_disks_device_info(disks, DISK, &raw mut info.known, ptr::null()), FS_INSPECT_OK);
    assert_eq!(info.known.struct_size, size_of::<FsInspectDeviceInfo>());
    assert_eq!(info.known.size, 1 << 20);
    assert_eq!(info.added, [0xAB; 16], "written past what the library has");
    fs_inspect_disks_free(disks);
}

#[test]
fn pointers_are_checked_and_named() {
    let disk = zero_disk();
    let path = path_of(&disk);
    let spec = FsInspectDiskSpec { paths: &path.as_ptr(), path_count: 1, flags: FS_INSPECT_DISK_FLAG_RAW, ..sized() };
    let mut disks = ptr::null_mut();
    assert_eq!(
        fs_inspect_disks_open(&spec, 1, ptr::null(), ptr::null_mut(), ptr::null()),
        FS_INSPECT_E_INVALID_ARGUMENT
    );
    assert_eq!(last_error(), "out must not be NULL");
    assert_eq!(
        fs_inspect_disks_open(ptr::null(), 1, ptr::null(), &mut disks, ptr::null()),
        FS_INSPECT_E_INVALID_ARGUMENT
    );
    assert_eq!(last_error(), "specs must not be NULL");
    let no_paths = FsInspectDiskSpec { paths: ptr::null(), path_count: 1, ..spec };
    assert_eq!(
        fs_inspect_disks_open(&no_paths, 1, ptr::null(), &mut disks, ptr::null()),
        FS_INSPECT_E_INVALID_ARGUMENT
    );
    assert_eq!(last_error(), "paths must not be NULL");
    assert_eq!(
        fs_inspect_disks_device_info(ptr::null(), DISK, &mut sized(), ptr::null()),
        FS_INSPECT_E_INVALID_ARGUMENT
    );
    assert_eq!(last_error(), "disks must not be NULL");
    let (status, disks) = open(&[path.as_ptr()], ptr::null());
    assert_eq!(status, FS_INSPECT_OK, "{}", last_error());
    assert_eq!(fs_inspect_disks_device_info(disks, DISK, ptr::null_mut(), ptr::null()), FS_INSPECT_E_INVALID_ARGUMENT);
    assert_eq!(last_error(), "out must not be NULL");
    // A call that succeeds clears the last error.
    assert_eq!(fs_inspect_disks_device_info(disks, DISK, &mut sized(), ptr::null()), FS_INSPECT_OK);
    assert_eq!(last_error(), "");
    fs_inspect_disks_free(disks);
    // NULL frees nothing.
    fs_inspect_disks_free(ptr::null_mut());
}

#[test]
fn strings_are_utf8_and_named() {
    let disk = zero_disk();
    let path = path_of(&disk);
    let bad = c"\xff";
    assert_eq!(open(&[bad.as_ptr()], ptr::null()).0, FS_INSPECT_E_INVALID_ARGUMENT);
    assert_eq!(last_error(), "paths[0] is not valid UTF-8");
    assert_eq!(open(&[path.as_ptr(), bad.as_ptr()], ptr::null()).0, FS_INSPECT_E_INVALID_ARGUMENT);
    assert_eq!(last_error(), "paths[1] is not valid UTF-8");
    // An optional string: NULL and "" are absent, anything else must be UTF-8.
    for (dir, ok) in [(ptr::null(), true), (c"".as_ptr(), true), (bad.as_ptr(), false)] {
        let opts = FsInspectOpenOptions { scratch_dir: dir, ..sized() };
        let (status, disks) = open(&[path.as_ptr()], &opts);
        if ok {
            assert_eq!(status, FS_INSPECT_OK, "{}", last_error());
        } else {
            assert_eq!(
                (status, last_error().as_str()),
                (FS_INSPECT_E_INVALID_ARGUMENT, "scratch_dir is not valid UTF-8")
            );
        }
        fs_inspect_disks_free(disks);
    }
}
