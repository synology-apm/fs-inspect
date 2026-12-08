"""Files opened with their directory's small files read ahead (``Fs.read_ahead``)."""

from __future__ import annotations

import asyncio

import pytest

import fs_inspect as fi
from fs_inspect import aio

from .conftest import read_all, root


def top_listing(fs: fi.Fs, want: fi.Want = fi.Want.STAT) -> fi.Listing:
    return fs.dir(root(fs).node, fi.DirOptions(want=want)).collect()


def small_files(listing: fi.Listing) -> list[int]:
    """The positions of the small files a read-ahead reads (the default ``file_max``)."""
    siblings = listing.siblings
    file_max = fi.ReadAheadOptions().file_max
    return [i for i in range(len(siblings)) if siblings[i].readable and siblings[i].size <= file_max]


def with_bytes(listing: fi.Listing) -> list[int]:
    """The small files with bytes to read: only a read of some runs a batch."""
    siblings = listing.siblings
    return [i for i in small_files(listing) if siblings[i].size > 0]


def whole(fs: fi.Fs, listing: fi.Listing, index: int) -> bytes:
    return read_all(fs.open(listing[index].entry.node))


def test_files_of_a_directory_opened_backwards_are_read_ahead_from_the_second(
    ntfs: fi.Fs,
) -> None:
    listing = top_listing(ntfs)
    assert listing.is_whole
    siblings = listing.siblings
    assert len(siblings) == len(listing)
    files = small_files(listing)
    assert len(files) >= 3, listing.ids
    assert all(siblings[i].node == listing[i].entry.node for i in files)
    # A batch large enough for every file.
    ahead = ntfs.read_ahead(fi.ReadAheadOptions(batch_files=1000, batch_bytes=1 << 30, kept_bytes=1 << 30))
    first, *rest = reversed(files)
    # The second opened has bytes to read, so its read runs the batch.
    rest.sort(key=lambda i: siblings[i].size == 0)
    assert read_all(ahead.open(listing, first)) == whole(ntfs, listing, first)
    assert ahead.stats.batches == 0, "the first opened is read alone"
    second = ahead.open(listing, rest[0])
    assert ahead.stats.batches == 0, "opening reads no batch"
    assert second.stat.size == siblings[rest[0]].size
    for i in rest:
        f = second if i == rest[0] else ahead.open(listing, i)
        assert read_all(f) == whole(ntfs, listing, i), i
    s = ahead.stats
    assert (s.misses, s.batches, s.kept_files, s.evicted_unread_bytes) == (2, 1, 0, 0)
    assert s.hits + 1 == s.files_read == len(rest)


def test_a_handle_of_another_context_starts_no_batch_but_takes_what_one_read(ntfs: fi.Fs) -> None:
    listing = top_listing(ntfs)
    a, b = with_bytes(listing)[:2]
    ahead = ntfs.read_ahead(fi.ReadAheadOptions(read_context=object()))
    read_all(ahead.open(listing, a))
    batched = ahead.open(listing, b)
    assert read_all(batched.with_read_context(object())) == whole(ntfs, listing, b)
    assert ahead.stats.batches == 0, "another context reads alone"
    assert read_all(batched) == whole(ntfs, listing, b)
    assert ahead.stats.batches == 1
    assert read_all(batched.with_read_context(None)) == whole(ntfs, listing, b), "what a batch read, to any handle"
    assert ahead.stats.batches == 1


def test_a_listing_of_names_only_is_not_read_ahead(ntfs: fi.Fs) -> None:
    ahead = ntfs.read_ahead()
    # Without stats no entry is known to be a small file: each is opened alone.
    bare = top_listing(ntfs, fi.Want.NONE)
    assert bare.is_whole and small_files(bare) == []
    late = ntfs.dir(bare.dir)
    late.seek(1)
    assert not late.collect().is_whole
    for i in range(len(bare)):
        if bare[i].kind == fi.NodeKind.FILE:
            assert read_all(ahead.open(bare, i)) == whole(ntfs, bare, i)
    assert ahead.stats.batches == 0


def test_a_listing_of_entry_stats_is_read_ahead(ntfs: fi.Fs) -> None:
    ahead = ntfs.read_ahead()
    shown = ntfs.dir(top_listing(ntfs, fi.Want.NONE).dir, fi.DirOptions(entry_stat=True)).collect()
    small = small_files(shown)
    assert len(small) > 2
    for i in small:
        assert read_all(ahead.open(shown, i)) == whole(ntfs, shown, i)
    assert ahead.stats.batches > 0


def test_an_index_past_the_siblings_is_refused(ntfs: fi.Fs) -> None:
    listing = top_listing(ntfs)
    siblings = listing.siblings
    with pytest.raises(fi.InvalidArgumentError):
        ntfs.read_ahead().open(listing, len(siblings))


def test_kept_files_go_with_clear_and_a_forgotten_directory_starts_again(ntfs: fi.Fs) -> None:
    listing = top_listing(ntfs)
    siblings, dir = listing.siblings, listing.dir
    files = small_files(listing)
    a, b = with_bytes(listing)[:2]
    ahead = ntfs.read_ahead()
    read_all(ahead.open(listing, a))
    read_all(ahead.open(listing, b))
    s = ahead.stats
    assert s.kept_files == s.files_read - 1 > 0
    kept = [i for i in files if ahead.is_kept(siblings[i].node)]
    assert len(kept) == s.kept_files and b not in kept
    ahead.clear()
    s = ahead.stats
    assert (s.kept_files, s.kept_bytes) == (0, 0) and s.evicted_unread_bytes > 0
    ahead.forget(dir)
    read_all(ahead.open(listing, kept[0]))
    assert ahead.stats.batches == 1, "a first opening again"


def test_the_options_bound_a_batch(ntfs: fi.Fs) -> None:
    o = fi.ReadAheadOptions(batch_files=2)
    assert o.batch_files == 2 and o.file_max > 0
    listing = top_listing(ntfs)
    a, b = with_bytes(listing)[:2]
    ahead = ntfs.read_ahead(o)
    read_all(ahead.open(listing, a))
    assert read_all(ahead.open(listing, b)) == whole(ntfs, listing, b)
    assert ahead.stats.files_read == 2


def test_the_async_read_ahead_reads_a_batch_on_the_runner(ntfs: fi.Fs) -> None:
    async def scenario() -> None:
        afs = aio.AsyncFs(ntfs)
        [r] = await afs.visible_roots()
        listing = await afs.dir(r.node, fi.DirOptions(want=fi.Want.STAT)).collect()
        a, b = with_bytes(listing)[:2]
        ahead = afs.read_ahead(fi.ReadAheadOptions(batch_files=2))
        async with await ahead.open(listing, a) as f:
            assert await f.read() == await asyncio.to_thread(whole, ntfs, listing, a)
        assert ahead.stats.batches == 0, "the first opened is read alone"
        async with await ahead.open(listing, b) as f:
            assert isinstance(f, aio.AsyncFile)
            assert await f.read() == await asyncio.to_thread(whole, ntfs, listing, b)
        s = ahead.stats
        assert (s.batches, s.files_read, s.kept_files) == (1, 2, 1)
        [kept] = [i for i in small_files(listing) if ahead.is_kept(listing.siblings[i].node)]
        async with await ahead.open(listing, kept) as f:
            assert await f.read() == await asyncio.to_thread(whole, ntfs, listing, kept), "kept"
        assert (ahead.stats.hits, ahead.stats.batches) == (1, 1)

    asyncio.run(scenario())
