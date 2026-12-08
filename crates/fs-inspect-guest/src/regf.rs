//! A read-only reader of Windows registry hive files (`regf`), enough to look up keys by path
//! and read their values.
//!
//! # Layout
//!
//! A hive starts with a 4 KiB base block: the signature `regf`, the offset of the root key's cell
//! at 0x24 and the size of the hive bins data at 0x28. The hive bins follow from byte 0x1000.
//! Each bin starts with a 32-byte header (`hbin`, its offset from the first bin, its size, a
//! multiple of 4 KiB) and holds cells. Cell offsets count from the first bin.
//!
//! A cell starts with its size as an `i32`: negative when the cell is allocated, positive when it
//! is free. The cells used here:
//!
//! - `nk`, a key: subkey count at 20, subkey list at 28, value count at 36, value list at 40,
//!   name length at 72, the name at 76. Flag 0x20 at 2 means the name has one byte per
//!   character; otherwise it is UTF-16LE.
//! - `lf` and `lh` (pairs of key offset and name hash), `li` (key offsets): the subkey lists, a
//!   16-bit count at 2 and the entries from 4. `ri` lists such lists.
//! - A value list: a cell of `u32` offsets of `vk` cells, as many as the key's value count.
//! - `vk`, a value: name length at 2, data size at 4, data offset at 8, type at 12, flags at 16
//!   (0x1: one byte per character in the name), the name at 20. When the size's high bit is set,
//!   the data (at most 4 bytes) is the offset field itself. Data over 16344 bytes may be split
//!   into segments by a `db` cell; this reader refuses those.
//!
//! The hive is read through a [`ConfigFile`], a cell at a time as a lookup reaches it: the base
//! block, then the 4 KiB pages holding each cell, each page read once. A subkey looked up by
//! name reads only the keys whose `lh` hash or `lf` hint fits the name (every key of an `li`
//! list), and a value's data cell is read only for a value asked for by name. Every offset and
//! length is checked against the hive bins as its cell is read, and counts are bounded by the
//! cells that hold them, so a damaged hive gives an error, never a panic or an unbounded
//! allocation.
//! Of the bins' headers only the first one's is checked. The base block's checksum and
//! sequence numbers are not checked: a hive copied from a running system may be dirty and
//! still readable.

use crate::ConfigFile;
use fs_inspect_core::bytes::{slice, u16_at, u32_at};
use fs_inspect_core::{Error, Result};
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

const BASE_BLOCK: usize = 0x1000;
const BIN_HEADER: usize = 32;
const BIN_ALIGN: u32 = 0x1000;
/// The unit pages are read and kept in.
const PAGE: u64 = 0x1000;
const NAME_IS_BYTES_KEY: u16 = 0x20;
const NAME_IS_BYTES_VALUE: u16 = 0x1;
const DATA_RESIDENT: u32 = 0x8000_0000;
/// The largest value data kept in one cell; past it, data may be split by a `db` cell.
const MAX_SINGLE_CELL_DATA: u32 = 16344;
/// The most subkeys one key may list (an `ri` list can name the same list many times).
const MAX_SUBKEYS: usize = 1 << 20;

fn corrupt(msg: impl std::fmt::Display) -> Error {
    Error::corrupt(format_args!("registry hive: {msg}"))
}

/// A hive read through a [`ConfigFile`], the pages read kept for the hive's life.
pub struct Hive<'a> {
    file: Box<dyn ConfigFile + 'a>,
    /// The end of the hive bins that lie inside the file.
    end: u64,
    root: u32,
    pages: Mutex<HashMap<u64, Box<[u8]>>>,
}

impl std::fmt::Debug for Hive<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hive").field("end", &self.end).field("root", &self.root).finish_non_exhaustive()
    }
}

impl<'a> Hive<'a> {
    /// Check the base block, the first hive bin's header and the root key. The file may stop
    /// short of the hive's full size (a prefix): cells past its end are errors when they are
    /// reached.
    pub fn open(file: impl ConfigFile + 'a) -> Result<Hive<'a>> {
        let size = file.size();
        if size < (BASE_BLOCK + BIN_HEADER) as u64 {
            return Err(Error::format("registry hive: shorter than its base block and first bin"));
        }
        let mut head = vec![0u8; BASE_BLOCK + BIN_HEADER];
        file.read_exact_at(0, &mut head)?;
        if &head[..4] != b"regf" {
            return Err(Error::format("registry hive: no regf signature"));
        }
        let root = u32_at(&head, 0x24)?;
        let data_size = u64::from(u32_at(&head, 0x28)?);
        let end = (BASE_BLOCK as u64).saturating_add(data_size).min(size);
        if end < (BASE_BLOCK + BIN_HEADER) as u64 {
            return Err(corrupt("the first hive bin is cut short"));
        }
        let header = &head[BASE_BLOCK..];
        if &header[..4] != b"hbin" {
            return Err(corrupt(format_args!("no hbin signature at {BASE_BLOCK:#x}")));
        }
        let offset = u32_at(header, 4)?;
        let bin_size = u32_at(header, 8)?;
        if offset != 0 {
            return Err(corrupt(format_args!("the hive bin at {BASE_BLOCK:#x} says it is at {offset:#x}")));
        }
        if bin_size == 0 || bin_size % BIN_ALIGN != 0 {
            return Err(corrupt(format_args!("the hive bin at {BASE_BLOCK:#x} has size {bin_size:#x}")));
        }
        let hive = Hive { file: Box::new(file), end, root, pages: Mutex::default() };
        hive.root()?;
        Ok(hive)
    }

    /// The root key.
    pub fn root(&self) -> Result<Key<'_>> {
        Key::read(self, self.root)
    }

    /// The key at `path` below the root: names separated by `\`, matched without regard to
    /// case (each character upper-cased on its own). Empty components are skipped, so `""` and
    /// `"\"` are the root. `None` when a key on the way does not exist.
    pub fn key(&self, path: &str) -> Result<Option<Key<'_>>> {
        let mut key = self.root()?;
        for part in path.split('\\').filter(|p| !p.is_empty()) {
            match key.subkey(part)? {
                Some(k) => key = k,
                None => return Ok(None),
            }
        }
        Ok(Some(key))
    }

    /// The body of the allocated cell at `offset` (without its size field).
    fn cell(&self, offset: u32) -> Result<Vec<u8>> {
        let bad = |what: &str| corrupt(format_args!("cell {offset:#x}: {what}"));
        let at = (BASE_BLOCK as u64).saturating_add(u64::from(offset));
        if at.saturating_add(4) > self.end {
            return Err(bad("past the end of the hive bins"));
        }
        let size = u32_at(&self.bytes(at, 4)?, 0)? as i32;
        if size >= 0 {
            return Err(bad("not allocated"));
        }
        let len = u64::from(size.unsigned_abs());
        if len < 8 {
            return Err(bad("too small"));
        }
        if at.saturating_add(len) > self.end {
            return Err(bad("runs past the end of the hive bins"));
        }
        self.bytes(at + 4, (len - 4) as usize)
    }

    /// `len` bytes at file offset `at` (inside the hive bins), from the pages that hold them.
    fn bytes(&self, at: u64, len: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        let mut pos = at;
        let end = at + len as u64;
        let mut pages = self.pages.lock().unwrap_or_else(PoisonError::into_inner);
        while pos < end {
            let index = pos / PAGE;
            let page = match pages.get(&index) {
                Some(p) => p,
                None => {
                    let start = index * PAGE;
                    let mut buf = vec![0u8; (self.end.min(start + PAGE) - start) as usize];
                    self.file.read_exact_at(start, &mut buf)?;
                    pages.entry(index).or_insert(buf.into_boxed_slice())
                }
            };
            let from = (pos - index * PAGE) as usize;
            let to = page.len().min(from + (end - pos) as usize);
            out.extend_from_slice(&page[from..to]);
            pos = index * PAGE + to as u64;
        }
        Ok(out)
    }
}

/// One key of a [`Hive`].
#[derive(Debug, Clone)]
pub struct Key<'a> {
    hive: &'a Hive<'a>,
    name: String,
    subkey_count: u32,
    subkey_list: u32,
    value_count: u32,
    value_list: u32,
}

impl<'a> Key<'a> {
    fn read(hive: &'a Hive<'a>, offset: u32) -> Result<Key<'a>> {
        let c = &hive.cell(offset)?;
        if c.len() < 76 || &c[..2] != b"nk" {
            return Err(corrupt(format_args!("cell {offset:#x} is not a key")));
        }
        let flags = u16_at(c, 2)?;
        let name_len = u16_at(c, 72)? as usize;
        let raw = slice(c, 76, name_len).map_err(|_| corrupt(format_args!("key {offset:#x}: name past its cell")))?;
        Ok(Key {
            hive,
            name: decode_name(raw, flags & NAME_IS_BYTES_KEY != 0),
            subkey_count: u32_at(c, 20)?,
            subkey_list: u32_at(c, 28)?,
            value_count: u32_at(c, 36)?,
            value_list: u32_at(c, 40)?,
        })
    }

    /// The key's name, as stored.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The subkeys, in the order of the key's list (sorted by upper-cased name in a hive
    /// Windows wrote).
    pub fn subkeys(&self) -> Result<Vec<Key<'a>>> {
        let mut offsets = Vec::new();
        if self.subkey_count != 0 {
            self.list_offsets(self.subkey_list, true, &mut offsets)?;
        }
        offsets.into_iter().map(|o| Key::read(self.hive, o)).collect()
    }

    /// The subkey named `name` (without regard to case). Only the keys whose list entry's hint
    /// fits `name` are read.
    pub fn subkey(&self, name: &str) -> Result<Option<Key<'a>>> {
        if self.subkey_count == 0 {
            return Ok(None);
        }
        let mut entries = Vec::new();
        self.list_entries(self.subkey_list, true, &mut entries)?;
        let wanted = Wanted::new(name);
        for (offset, hint) in entries {
            if !wanted.may_be(hint) {
                continue;
            }
            let key = Key::read(self.hive, offset)?;
            if same_name(&key.name, name) {
                return Ok(Some(key));
            }
        }
        Ok(None)
    }

    /// The key offsets of the subkey list at `offset`.
    fn list_offsets(&self, offset: u32, top: bool, out: &mut Vec<u32>) -> Result<()> {
        let mut entries = Vec::new();
        self.list_entries(offset, top, &mut entries)?;
        out.extend(entries.into_iter().map(|(o, _)| o));
        Ok(())
    }

    /// The entries of the subkey list at `offset`: each key's offset and its name's hint. `ri`
    /// lists only at the top.
    fn list_entries(&self, offset: u32, top: bool, out: &mut Vec<(u32, Hint)>) -> Result<()> {
        let c = &self.hive.cell(offset)?;
        let sig = c.get(..2).ok_or_else(|| corrupt("subkey list too small"))?;
        let count = u16_at(c, 2)? as usize;
        let stride = match sig {
            b"lf" | b"lh" => 8,
            b"li" | b"ri" => 4,
            _ => return Err(corrupt(format_args!("cell {offset:#x} is not a subkey list"))),
        };
        let entries = slice(c, 4, count * stride)
            .map_err(|_| corrupt(format_args!("subkey list {offset:#x} runs past its cell")))?;
        for e in entries.chunks_exact(stride) {
            let o = u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
            if sig == b"ri" {
                if !top {
                    return Err(corrupt(format_args!("subkey list {offset:#x}: an ri list inside an ri list")));
                }
                self.list_entries(o, false, out)?;
            } else {
                if out.len() >= MAX_SUBKEYS {
                    return Err(Error::limit(format_args!(
                        "registry hive: more than {MAX_SUBKEYS} subkeys in one key"
                    )));
                }
                let hint = match sig {
                    b"lh" => Hint::Hash(u32::from_le_bytes([e[4], e[5], e[6], e[7]])),
                    b"lf" => Hint::Prefix([e[4], e[5], e[6], e[7]]),
                    _ => Hint::None,
                };
                out.push((o, hint));
            }
        }
        Ok(())
    }

    /// The values, in the order of the key's value list.
    pub fn values(&self) -> Result<Vec<Value>> {
        self.values_where(|_| true)
    }

    /// The values whose names `keep` keeps, in the order of the key's value list. Every value's
    /// name is read; its data only when kept.
    pub fn values_where(&self, keep: impl Fn(&str) -> bool) -> Result<Vec<Value>> {
        if self.value_count == 0 {
            return Ok(Vec::new());
        }
        let c = &self.hive.cell(self.value_list)?;
        let list = (self.value_count as usize).checked_mul(4).and_then(|n| c.get(..n)).ok_or_else(|| {
            corrupt(format_args!("value list {:#x} shorter than its {} values", self.value_list, self.value_count))
        })?;
        let mut out = Vec::new();
        for e in list.as_chunks::<4>().0 {
            if let Some(v) = self.value_at(u32::from_le_bytes(*e), &keep)? {
                out.push(v);
            }
        }
        Ok(out)
    }

    /// The value named `name` (without regard to case; `""` is the key's default value).
    pub fn value(&self, name: &str) -> Result<Option<Value>> {
        Ok(self.values_where(|n| same_name(n, name))?.into_iter().next())
    }

    /// The value at `offset`, when `keep` keeps its name.
    fn value_at(&self, offset: u32, keep: &impl Fn(&str) -> bool) -> Result<Option<Value>> {
        let c = &self.hive.cell(offset)?;
        if c.len() < 20 || &c[..2] != b"vk" {
            return Err(corrupt(format_args!("cell {offset:#x} is not a value")));
        }
        let name_len = u16_at(c, 2)? as usize;
        let size = u32_at(c, 4)?;
        let data_offset = u32_at(c, 8)?;
        let kind = u32_at(c, 12)?;
        let flags = u16_at(c, 16)?;
        let raw = slice(c, 20, name_len).map_err(|_| corrupt(format_args!("value {offset:#x}: name past its cell")))?;
        let name = decode_name(raw, flags & NAME_IS_BYTES_VALUE != 0);
        if !keep(&name) {
            return Ok(None);
        }
        let data = if size & DATA_RESIDENT != 0 {
            let len = (size & !DATA_RESIDENT) as usize;
            if len > 4 {
                return Err(corrupt(format_args!("value {offset:#x}: {len} bytes kept in the offset field")));
            }
            data_offset.to_le_bytes()[..len].to_vec()
        } else if size == 0 {
            Vec::new()
        } else {
            let d = self.hive.cell(data_offset)?;
            if size > MAX_SINGLE_CELL_DATA && d.starts_with(b"db") {
                return Err(Error::unsupported(format_args!("registry hive: value {name:?} split into segments (db)")));
            }
            d.get(..size as usize)
                .ok_or_else(|| corrupt(format_args!("value {offset:#x}: {size} bytes of data in a smaller cell")))?
                .to_vec()
        };
        Ok(Some(Value { name, kind, data }))
    }
}

/// What a subkey list entry tells of its key's name.
#[derive(Debug, Clone, Copy)]
enum Hint {
    /// `li`: nothing.
    None,
    /// `lh`: the hash of the upper-cased name (`h * 37 + c` over its UTF-16 units).
    Hash(u32),
    /// `lf`: the name's first 4 characters, one byte each, zero-padded.
    Prefix([u8; 4]),
}

/// A name looked up, as list hints are checked against it.
struct Wanted<'n> {
    name: &'n str,
    /// The `lh` hash, when the name is ASCII: the upper case of other characters is the
    /// hive's writer's, which may not be Rust's.
    hash: Option<u32>,
}

impl<'n> Wanted<'n> {
    fn new(name: &'n str) -> Wanted<'n> {
        let hash = name.is_ascii().then(|| {
            name.bytes().fold(0u32, |h, b| h.wrapping_mul(37).wrapping_add(u32::from(b.to_ascii_uppercase())))
        });
        Wanted { name, hash }
    }

    /// Whether a key with `hint` may be named so: false only when the hint rules it out.
    fn may_be(&self, hint: Hint) -> bool {
        match hint {
            Hint::None => true,
            Hint::Hash(h) => self.hash.is_none_or(|mine| mine == h),
            Hint::Prefix(p) => {
                let mut chars = self.name.chars();
                for b in p {
                    let c = chars.next().unwrap_or('\0');
                    if !c.is_ascii() || !b.is_ascii() {
                        return true;
                    }
                    if !c.eq_ignore_ascii_case(&char::from(b)) {
                        return false;
                    }
                    if c == '\0' {
                        return true;
                    }
                }
                true
            }
        }
    }
}

/// A value of a [`Key`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    /// The name; empty for the key's default value.
    pub name: String,
    /// The type (`REG_*`: 1 `REG_SZ`, 3 `REG_BINARY`, 4 `REG_DWORD`, ...).
    pub kind: u32,
    pub data: Vec<u8>,
}

/// `REG_SZ`.
pub const REG_SZ: u32 = 1;
/// `REG_EXPAND_SZ`.
pub const REG_EXPAND_SZ: u32 = 2;
/// `REG_BINARY`.
pub const REG_BINARY: u32 = 3;
/// `REG_DWORD`.
pub const REG_DWORD: u32 = 4;
/// `REG_MULTI_SZ`.
pub const REG_MULTI_SZ: u32 = 7;
/// `REG_QWORD`.
pub const REG_QWORD: u32 = 11;

/// A name stored with one byte per character (Latin-1), or as UTF-16LE.
fn decode_name(raw: &[u8], bytes: bool) -> String {
    if bytes {
        raw.iter().map(|&b| char::from(b)).collect()
    } else {
        let units: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        String::from_utf16_lossy(&units)
    }
}

/// Registry names compare without regard to case: character by character, each upper-cased when
/// its upper case is one character.
fn same_name(a: &str, b: &str) -> bool {
    a.chars().map(upper).eq(b.chars().map(upper))
}

fn upper(c: char) -> char {
    let mut u = c.to_uppercase();
    match (u.next(), u.next()) {
        (Some(x), None) => x,
        _ => c,
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
